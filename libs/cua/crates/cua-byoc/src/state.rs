// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

//! `<cua home>/cloud/state.json` (0600): this home's owner id, the
//! connected clouds (names only) and every resource Cua created, with its
//! cloud id. A resource is recorded before it exists in the cloud (by the
//! name Cua chose), so a create that dies half way is still found and
//! cleaned up.
//!
//! **Older cua next to this one.** cua 0.7 and 0.8 read this file too and
//! write it back with only the keys they know, so a link's `auth`,
//! `budget_usd_month`, `max_size` and the closed-month `spent` would be
//! lost after one run of an older cua. Those keys are also kept in
//! `<cua home>/cloud/links.json` ([`Links`]) and put back on the next read
//! when the older cua kept the link as it was. A federated link is written
//! with the profile [`FEDERATED_PROFILE`], which no AWS or Modal config
//! has, so an older cua refuses it instead of using the default profile.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::audit::{AuditLog, CloudAuditEntry};
use crate::model::{Connection, Resource};

/// The profile a federated (`oidc`, `sealed`) link has on disk. No AWS or
/// Modal config names it, so a cua from before federation that reads the
/// link fails with "profile not found" instead of signing in with the
/// default profile; this cua reads it back as no profile.
pub const FEDERATED_PROFILE: &str = "cua-federated-link";

/// The file's content.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct State {
    /// A random id for this cua home, the `cua-owner` tag value.
    #[serde(default)]
    owner_id: String,
    #[serde(default)]
    connections: Vec<Connection>,
    #[serde(default)]
    resources: Vec<Resource>,
    /// What machines that are no longer recorded cost this month, per
    /// provider (the rest of [`Store::spent_month`]).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    spent: std::collections::BTreeMap<String, Spent>,
    /// Recently confirmed cloud deletions/absences (bounded), so repeat
    /// deletes and post-sweep sandbox cleanup stay idempotent without
    /// treating unknown IDs as deleted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confirmed_deleted: Vec<ConfirmedDeletion>,
    /// Non-default sandbox state directories observed by `SandboxesBuilder`,
    /// stored as UTF-8 strings so confirmed deletions referenced by local
    /// sandbox files in custom `state_dir` locations remain pinned until
    /// cleaned up.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs: Vec<String>,
    /// Non-UTF-8 Unix sandbox state directories encoded as base64 raw OS bytes
    /// so custom non-UTF-8 directories persist safely across fresh `Store`s
    /// without panicking JSON serialization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs_raw: Vec<String>,
}

const MAX_CONFIRMED_DELETED: usize = 256;
const MAX_EMPTY_STATE_DIRS: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ConfirmedDeletion {
    provider: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    resource_type: String,
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    region: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    account: String,
    #[serde(default)]
    confirmed_at: u64,
}

/// One provider's closed spend in one month.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Spent {
    /// `YYYY-MM` (UTC).
    month: String,
    /// US dollars.
    usd: f64,
}

/// `<cua home>/cloud/links.json`: what an older cua drops from
/// `state.json` when it writes it back (see the module docs). Deprecated
/// once no supported cua predates federation (CUA-2046).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Links {
    /// Per provider.
    #[serde(default)]
    pub links: std::collections::BTreeMap<String, Link>,
    /// `state.json`'s `spent`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    spent: std::collections::BTreeMap<String, Spent>,
    /// `state.json`'s `confirmed_deleted`, restored if an older writer drops it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confirmed_deleted: Vec<ConfirmedDeletion>,
    /// `state.json`'s `sandbox_state_dirs`, restored if an older writer drops it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs: Vec<String>,
    /// `state.json`'s `sandbox_state_dirs_raw`, restored if an older writer drops it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs_raw: Vec<String>,
}

/// `<cua home>/cloud/provenance.json`: bounded sidecar for confirmed deletion
/// provenance and custom sandbox state directories that older writers
/// (including versions that rewrite both `state.json` and `links.json`) do not
/// touch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Provenance {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    confirmed_deleted: Vec<ConfirmedDeletion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sandbox_state_dirs_raw: Vec<String>,
}

struct SandboxBinding {
    name: String,
    provider: String,
    id: String,
    relay_machine: String,
}

/// One link's keys an older cua does not know, plus what identifies the
/// link they belong to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Link {
    /// The link they belong to: the account it reached...
    #[serde(default)]
    pub account: String,
    /// ...and when it was made (an older cua that links again changes it).
    #[serde(default)]
    pub connected_at: String,
    /// The profile it had (empty for a federated link).
    #[serde(default)]
    pub profile: String,
    /// Extended connection options serialized flat alongside the header fields.
    #[serde(flatten)]
    pub extras: crate::model::ConnectionExtras,
}

impl std::ops::Deref for Link {
    type Target = crate::model::ConnectionExtras;
    fn deref(&self) -> &Self::Target {
        &self.extras
    }
}

impl std::ops::DerefMut for Link {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.extras
    }
}

impl Link {
    /// What `c` has that an older cua would drop, if anything.
    fn of(c: &Connection) -> Option<Link> {
        if !c.has_extended_options() {
            return None;
        }
        Some(Link {
            account: c.account.clone(),
            connected_at: c.connected_at.clone(),
            profile: c.profile.clone(),
            extras: c.extras.clone(),
        })
    }

    /// Whether `c` is this link after an older cua wrote it back: its new
    /// keys gone, the rest as it was.
    fn stripped(&self, c: &Connection) -> bool {
        !c.has_extended_options()
            && c.account == self.account
            && c.connected_at == self.connected_at
    }
}

/// The account-wide month spend of a linked cloud (OIDC or sealed): this
/// home reports what it spent there, and learns what the account's devices
/// spent together ([`crate::spend`]).
#[async_trait::async_trait]
pub trait AccountSpend: Send + Sync {
    /// Reports `local_usd` (this home's month spend on `conn`) and answers
    /// the account's total, `None` when it is not known (no issuer, an
    /// issuer without spend, offline). `fresh`: ask even when the same
    /// figure was reported a moment ago (a create needs the other devices'
    /// latest; background reports don't).
    async fn sync(&self, conn: &Connection, local_usd: f64, fresh: bool) -> Option<f64>;
    /// The account's total as last heard, without asking.
    fn cached(&self, conn: &Connection) -> Option<f64>;
}

/// How long a create waits for the account's spend before it goes on with
/// what it knows.
const ACCOUNT_SPEND_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// This home's cloud state. Every change is a read-modify-write under a
/// process lock with an atomic rename.
pub struct Store {
    path: PathBuf,
    lock: Mutex<()>,
    audit: AuditLog,
    usage: crate::usage::UsageLog,
    account_spend: Mutex<Option<std::sync::Arc<dyn AccountSpend>>>,
    sandbox_state_dirs: Mutex<Vec<PathBuf>>,
}

impl Store {
    /// The store under `home` (`<home>/cloud/state.json`).
    pub fn new(home: &Path) -> Self {
        Store {
            path: home.join("cloud").join("state.json"),
            lock: Mutex::new(()),
            audit: AuditLog::new(home),
            usage: crate::usage::UsageLog::new(home),
            account_spend: Mutex::new(None),
            sandbox_state_dirs: Mutex::new(Vec::new()),
        }
    }

    /// Registers a non-default sandbox `state_dir` observed when `Sandboxes`
    /// is constructed or writes a contrib sandbox file. Directories holding
    /// active contrib sandboxes are persisted immediately when cloud state
    /// already exists so fresh `Store`s observe late activation and non-UTF-8
    /// Unix paths without waiting for another write.
    pub(crate) fn register_sandbox_state_dir(&self, dir: &Path) {
        if dir.as_os_str().is_empty() {
            return;
        }
        let abs = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(dir))
                .unwrap_or_else(|_| dir.to_path_buf())
        };
        if self.home().is_some_and(|h| h.join("sandboxes") == abs) {
            return;
        }
        let active = dir_has_contrib_sandboxes(&abs);
        {
            let mut dirs = self.sandbox_state_dirs.lock().expect("sandbox state dirs");
            dirs.retain(|d| d != &abs);
            dirs.push(abs.clone());
            // Never evict directories that currently contain active contrib sandboxes.
            let mut empty_seen = 0usize;
            let mut keep = vec![false; dirs.len()];
            for (idx, d) in dirs.iter().enumerate().rev() {
                if dir_has_contrib_sandboxes(d) {
                    keep[idx] = true;
                } else if empty_seen < MAX_EMPTY_STATE_DIRS {
                    empty_seen += 1;
                    keep[idx] = true;
                }
            }
            let mut idx = 0;
            dirs.retain(|_| {
                let k = keep[idx];
                idx += 1;
                k
            });
        }
        if active && self.path.exists() {
            let _ = self.update(|_| {});
        }
    }

    /// Shares this home's spend on linked clouds with the account through
    /// `s` (set by [`crate::Clouds`] when federation is built in).
    pub fn set_account_spend(&self, s: std::sync::Arc<dyn AccountSpend>) {
        *self.account_spend.lock().expect("account spend") = Some(s);
    }

    fn account_spend_for(&self, conn: &Connection) -> Option<std::sync::Arc<dyn AccountSpend>> {
        if conn.auth.is_cli() {
            return None;
        }
        self.account_spend.lock().expect("account spend").clone()
    }

    /// The month's spend a new machine on `conn` is checked against: this
    /// home's, or the account's when that is higher (a linked cloud's
    /// budget is the account's, whichever device spends it). Asks the
    /// issuer for at most a few seconds; offline, this home's figure (and
    /// the account's last known one) decide.
    pub async fn spent_for_limits(&self, conn: &Connection, now: u64) -> std::io::Result<f64> {
        let local = self.spent_month(&conn.provider, now)?;
        let Some(hook) = self.account_spend_for(conn) else {
            return Ok(local);
        };
        let account =
            match tokio::time::timeout(ACCOUNT_SPEND_WAIT, hook.sync(conn, local, true)).await {
                Ok(v) => v,
                Err(_) => hook.cached(conn),
            };
        Ok(account.map_or(local, |a| a.max(local)))
    }

    /// The month's spend `cloud_status` shows for `conn`: this home's, or
    /// the account's last known total when higher.
    pub fn spent_for_status(&self, conn: &Connection, now: u64) -> f64 {
        let local = self.spent_month(&conn.provider, now).unwrap_or(0.0);
        self.account_spend_for(conn)
            .and_then(|h| h.cached(conn))
            .map_or(local, |a| a.max(local))
    }

    /// Reports this home's spend on `provider` to the account in the
    /// background (a linked cloud only; never blocks or fails the caller).
    pub fn share_spend(&self, provider: &str) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(Some(conn)) = self.connection(provider) else {
            return;
        };
        let Some(hook) = self.account_spend_for(&conn) else {
            return;
        };
        let Ok(local) = self.spent_month(provider, crate::model::now()) else {
            return;
        };
        handle.spawn(async move {
            let _ = tokio::time::timeout(ACCOUNT_SPEND_WAIT, hook.sync(&conn, local, false)).await;
        });
    }

    /// Rotates the audit log at `bytes` instead of 5 MB (tests).
    pub fn with_audit_rotation(mut self, bytes: u64) -> Self {
        self.audit = self.audit.rotating_at(bytes);
        self
    }

    /// Appends `e` to the audit log. The log is a record, not a gate: a
    /// write that fails is logged and never fails the action it describes.
    pub fn audit(&self, e: CloudAuditEntry) {
        if let Err(err) = self.audit.append(e) {
            tracing::warn!(path = %self.audit.path().display(), "cloud audit log not written: {err}");
        }
    }

    /// The newest `limit` audit entries, newest last.
    pub fn audit_entries(&self, limit: usize) -> std::io::Result<Vec<CloudAuditEntry>> {
        self.audit.read(limit)
    }

    /// Every machine run, closed ones from the usage log and the ones
    /// still recorded up to `now` ([`crate::usage`]).
    pub fn runs(&self, now: u64) -> std::io::Result<Vec<crate::usage::Usage>> {
        let mut runs = self.usage.read()?;
        runs.extend(
            self.resources()?
                .iter()
                .filter_map(|r| crate::usage::Usage::of(r, now)),
        );
        Ok(runs)
    }

    /// Where the audit log lives.
    pub fn audit_path(&self) -> &Path {
        self.audit.path()
    }

    /// Where it lives.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The cua home it belongs to.
    pub fn home(&self) -> Option<PathBuf> {
        self.path.parent()?.parent().map(Path::to_path_buf)
    }

    /// `<cua home>/cloud/links.json`.
    pub fn links_path(&self) -> PathBuf {
        self.path.with_file_name("links.json")
    }

    fn provenance_path(&self) -> PathBuf {
        self.path.with_file_name("provenance.json")
    }

    fn read(&self) -> std::io::Result<State> {
        let mut s: State = match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{}: {e}", self.path.display()),
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        self.restore(&mut s);
        Ok(s)
    }

    /// Puts back what an older cua dropped (see the module docs), and
    /// reads a federated link's placeholder profile as no profile.
    fn restore(&self, s: &mut State) {
        let links: Links = std::fs::read(self.links_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let prov: Provenance = std::fs::read(self.provenance_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for c in &mut s.connections {
            if let Some(l) = links.links.get(&c.provider)
                && l.stripped(c)
            {
                tracing::info!(
                    provider = %c.provider,
                    "restored the link's {} auth and limits an older cua left out",
                    l.auth.as_str()
                );
                c.extras = l.extras.clone();
            }
            if c.profile == FEDERATED_PROFILE {
                c.profile = String::new();
            }
        }
        if s.spent.is_empty() {
            s.spent = links.spent;
        }
        if s.confirmed_deleted.is_empty() {
            s.confirmed_deleted = if !links.confirmed_deleted.is_empty() {
                links.confirmed_deleted
            } else {
                prov.confirmed_deleted
            };
        }
        if s.sandbox_state_dirs.is_empty() {
            s.sandbox_state_dirs = if !links.sandbox_state_dirs.is_empty() {
                links.sandbox_state_dirs
            } else {
                prov.sandbox_state_dirs
            };
        }
        if s.sandbox_state_dirs_raw.is_empty() {
            s.sandbox_state_dirs_raw = if !links.sandbox_state_dirs_raw.is_empty() {
                links.sandbox_state_dirs_raw
            } else {
                prov.sandbox_state_dirs_raw
            };
        }
    }

    /// Writes `links.json` for `s` (removed when nothing in `s` needs it).
    fn write_links(&self, s: &State) -> std::io::Result<()> {
        let links = Links {
            links: s
                .connections
                .iter()
                .filter_map(|c| Link::of(c).map(|l| (c.provider.clone(), l)))
                .collect(),
            spent: s.spent.clone(),
            confirmed_deleted: s.confirmed_deleted.clone(),
            sandbox_state_dirs: s.sandbox_state_dirs.clone(),
            sandbox_state_dirs_raw: s.sandbox_state_dirs_raw.clone(),
        };
        let path = self.links_path();
        if links == Links::default() {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let mut b = serde_json::to_vec_pretty(&links).expect("links serialize");
        b.push(b'\n');
        write_atomic(&path, &b)
    }

    /// Writes `provenance.json` for `s` (removed when nothing in `s` needs it).
    fn write_provenance(&self, s: &State) -> std::io::Result<()> {
        let prov = Provenance {
            confirmed_deleted: s.confirmed_deleted.clone(),
            sandbox_state_dirs: s.sandbox_state_dirs.clone(),
            sandbox_state_dirs_raw: s.sandbox_state_dirs_raw.clone(),
        };
        let path = self.provenance_path();
        if prov == Provenance::default() {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let mut b = serde_json::to_vec_pretty(&prov).expect("provenance serialize");
        b.push(b'\n');
        write_atomic(&path, &b)
    }

    fn write(&self, s: &State) -> std::io::Result<()> {
        // The sidecars first: a crash between writes leaves sidecars ahead of
        // state.json, which a read only applies when state.json lacks them.
        self.write_provenance(s)?;
        self.write_links(s)?;
        let mut on_disk = s.clone();
        for c in &mut on_disk.connections {
            if !c.auth.is_cli() && c.profile.is_empty() {
                c.profile = FEDERATED_PROFILE.into();
            }
        }
        let mut b = serde_json::to_vec_pretty(&on_disk).expect("state serializes");
        b.push(b'\n');
        write_atomic(&self.path, &b)
    }

    fn sync_sandbox_state_dirs(&self, s: &mut State) {
        let mem_dirs = self
            .sandbox_state_dirs
            .lock()
            .expect("sandbox state dirs")
            .clone();
        let default_dir = self.home().map(|h| h.join("sandboxes"));
        let mut mem_utf8: Vec<String> = Vec::new();
        let mut mem_raw: Vec<String> = Vec::new();
        for d in &mem_dirs {
            if default_dir.as_deref() == Some(d.as_path()) {
                continue;
            }
            if let Some(u) = d.to_str() {
                let u = u.to_string();
                s.sandbox_state_dirs.retain(|x| x != &u);
                s.sandbox_state_dirs.push(u.clone());
                mem_utf8.push(u);
            } else if let Some(raw) = encode_raw_dir(d) {
                s.sandbox_state_dirs_raw.retain(|x| x != &raw);
                s.sandbox_state_dirs_raw.push(raw.clone());
                mem_raw.push(raw);
            }
        }
        // Keep all directories that currently hold active contrib sandbox files,
        // and bound only empty/inactive directories across UTF-8 and raw Unix
        // entries combined so active sandboxes are never evicted.
        let mut empty_seen = 0usize;
        let mut keep_raw = vec![false; s.sandbox_state_dirs_raw.len()];
        for (idx, encoded) in s.sandbox_state_dirs_raw.iter().enumerate().rev() {
            let Some(p) = decode_raw_dir(encoded) else {
                continue;
            };
            if default_dir.as_deref() == Some(p.as_path()) {
                continue;
            }
            if dir_has_contrib_sandboxes(&p) {
                keep_raw[idx] = true;
            } else if (mem_raw.contains(encoded) || p.exists()) && empty_seen < MAX_EMPTY_STATE_DIRS
            {
                empty_seen += 1;
                keep_raw[idx] = true;
            }
        }
        let mut idx = 0;
        s.sandbox_state_dirs_raw.retain(|_| {
            let k = keep_raw[idx];
            idx += 1;
            k
        });

        let mut keep_utf8 = vec![false; s.sandbox_state_dirs.len()];
        for (idx, raw) in s.sandbox_state_dirs.iter().enumerate().rev() {
            let p = Path::new(raw);
            if default_dir.as_deref() == Some(p) {
                continue;
            }
            if dir_has_contrib_sandboxes(p) {
                keep_utf8[idx] = true;
            } else if (mem_utf8.contains(raw) || p.exists()) && empty_seen < MAX_EMPTY_STATE_DIRS {
                empty_seen += 1;
                keep_utf8[idx] = true;
            }
        }
        let mut idx = 0;
        s.sandbox_state_dirs.retain(|_| {
            let k = keep_utf8[idx];
            idx += 1;
            k
        });
    }

    fn try_update<T>(
        &self,
        f: impl FnOnce(&mut State) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let _g = self.lock.lock().expect("cloud state lock");
        let mut s = self.read()?;
        self.sync_sandbox_state_dirs(&mut s);
        let out = f(&mut s)?;
        self.write(&s)?;
        Ok(out)
    }

    fn update<T>(&self, f: impl FnOnce(&mut State) -> T) -> std::io::Result<T> {
        self.try_update(|s| Ok(f(s)))
    }

    /// This home's owner id (created on first use): the `cua-owner` tag.
    pub fn owner_id(&self) -> std::io::Result<String> {
        {
            let _g = self.lock.lock().expect("cloud state lock");
            let s = self.read()?;
            if !s.owner_id.is_empty() {
                return Ok(s.owner_id);
            }
        }
        self.update(|s| {
            if s.owner_id.is_empty() {
                s.owner_id = format!("{:016x}", rand::random::<u64>());
            }
            s.owner_id.clone()
        })
    }

    /// The connection for `provider`, if connected.
    pub fn connection(&self, provider: &str) -> std::io::Result<Option<Connection>> {
        let _g = self.lock.lock().expect("cloud state lock");
        Ok(self
            .read()?
            .connections
            .into_iter()
            .find(|c| c.provider == provider))
    }

    /// Every connection.
    pub fn connections(&self) -> std::io::Result<Vec<Connection>> {
        let _g = self.lock.lock().expect("cloud state lock");
        Ok(self.read()?.connections)
    }

    /// Saves `c` (replacing the provider's earlier connection).
    pub fn connect(&self, c: Connection) -> std::io::Result<()> {
        self.update(|s| {
            s.connections.retain(|x| x.provider != c.provider);
            s.connections.push(c);
        })
    }

    /// Forgets `provider`'s connection; whether there was one.
    pub fn disconnect(&self, provider: &str) -> std::io::Result<bool> {
        self.update(|s| {
            let before = s.connections.len();
            s.connections.retain(|x| x.provider != provider);
            before != s.connections.len()
        })
    }

    /// Every recorded resource.
    pub fn resources(&self) -> std::io::Result<Vec<Resource>> {
        let _g = self.lock.lock().expect("cloud state lock");
        Ok(self.read()?.resources)
    }

    /// Records `r` (by provider, type and name, or id): inserts or replaces.
    ///
    /// Who started it ([`crate::model::STARTED_BY`]) is kept from the first
    /// record. A new record gets the agent this process runs for, else
    /// `user`; a record made before cua knew who started machines stays
    /// without one (unknown), so an older home is written back unchanged.
    pub fn record(&self, r: Resource) -> std::io::Result<()> {
        self.record_inner(r, None).map(|_| ())
    }

    /// Retain a failed allocation only if its original binding still applies.
    /// A sweep may have deleted or rebound it while ECS requests were in flight.
    pub(crate) fn record_rollback(
        &self,
        original: &Resource,
        failed: Resource,
    ) -> std::io::Result<bool> {
        self.record_inner(failed, Some(original))
    }

    fn record_inner(&self, mut r: Resource, rollback: Option<&Resource>) -> std::io::Result<bool> {
        let provider = r.provider.clone();
        let recorded = self.update(|s| {
            let earlier: Vec<&Resource> =
                s.resources.iter().filter(|x| x.same_identity(&r)).collect();
            if let Some(original) = rollback
                && (earlier.iter().any(|x| {
                    !x.same_creation(original)
                        || (!x.is_failed_create() && x.state != original.state)
                }) || (earlier.is_empty() && original.is_failed_create())
                    || s.confirmed_deleted.iter().any(|d| {
                        d.provider == r.provider
                            && d.resource_type == r.resource_type
                            && d.id == r.id
                    }))
            {
                return false;
            }
            let started_by = earlier
                .iter()
                .find_map(|x| x.extra.get(crate::model::STARTED_BY).cloned());
            if !r.extra.contains_key(crate::model::STARTED_BY) {
                let who = match started_by {
                    Some(w) => Some(w),
                    None if earlier.is_empty() => Some(
                        cua_sandbox_core::byoc::caller_agent().unwrap_or_else(|| "user".into()),
                    ),
                    None => None,
                };
                if let Some(who) = who {
                    r.extra.insert(crate::model::STARTED_BY.into(), who);
                }
            }
            if !r.id.is_empty() {
                s.confirmed_deleted.retain(|d| {
                    !(d.provider == r.provider
                        && (d.resource_type.is_empty() || d.resource_type == r.resource_type)
                        && d.id == r.id)
                });
            }
            s.resources.retain(|x| !x.same_identity(&r));
            s.resources.push(r);
            true
        })?;
        if recorded {
            self.share_spend(&provider);
        }
        Ok(recorded)
    }

    /// Atomically replaces a uniquely verified empty-ID `pending` record with
    /// its bound concrete-ID `updated` record (even if the cloud InstanceName
    /// changed), without loosening ordinary `Store::record` identity matching.
    /// Refuses with an error if the pending record is missing, if a concrete
    /// record for `updated.id` already exists, or if another local sandbox file
    /// already binds `updated.id`.
    pub(crate) fn upgrade_pending(
        &self,
        pending: &Resource,
        mut updated: Resource,
    ) -> std::io::Result<()> {
        if !pending.id.is_empty() || updated.id.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "upgrade_pending requires an empty-ID pending record and a concrete-ID replacement",
            ));
        }
        let provider = updated.provider.clone();
        let updated_id = updated.id.clone();
        let updated_type = updated.resource_type.clone();
        let pending_sandbox = pending.sandbox.clone();
        self.try_update(|s| {
            let matches_pending = |x: &Resource| x.id.is_empty() && x.same_identity(pending);
            if !s.resources.iter().any(matches_pending) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("pending record {} is no longer present", pending.name),
                ));
            }
            if s.resources.iter().any(|x| {
                !x.id.is_empty()
                    && x.provider == provider
                    && x.resource_type == updated_type
                    && x.id == updated_id
            }) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "cannot bind pending record {} to already-tracked {} {}",
                        pending.name, updated_type, updated_id
                    ),
                ));
            }
            if self.is_id_bound_by_other_sandbox_in(s, &provider, &updated_id, &pending_sandbox)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!(
                        "cannot bind pending record {} to {} {} referenced by an existing local sandbox file",
                        pending.name, updated_type, updated_id
                    ),
                ));
            }
            let started_by = s
                .resources
                .iter()
                .filter(|x| matches_pending(x))
                .find_map(|x| x.extra.get(crate::model::STARTED_BY).cloned());
            if !updated.extra.contains_key(crate::model::STARTED_BY)
                && let Some(who) = started_by
            {
                updated.extra.insert(crate::model::STARTED_BY.into(), who);
            }
            s.confirmed_deleted.retain(|d| {
                !(d.provider == updated.provider
                    && (d.resource_type.is_empty() || d.resource_type == updated.resource_type)
                    && d.id == updated.id)
            });
            s.resources.retain(|x| !matches_pending(x));
            s.resources.push(updated);
            Ok(())
        })?;
        self.share_spend(&provider);
        Ok(())
    }

    fn all_sandbox_dirs(
        &self,
        persisted_utf8: &[String],
        persisted_raw: &[String],
    ) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(home) = self.home() {
            dirs.push(home.join("sandboxes"));
        }
        for d in persisted_utf8 {
            let p = PathBuf::from(d);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        for encoded in persisted_raw {
            if let Some(p) = decode_raw_dir(encoded)
                && !dirs.contains(&p)
            {
                dirs.push(p);
            }
        }
        for d in self
            .sandbox_state_dirs
            .lock()
            .expect("sandbox state dirs")
            .iter()
        {
            if !dirs.contains(d) {
                dirs.push(d.clone());
            }
        }
        dirs
    }

    fn scan_sandbox_bindings(
        &self,
        persisted_utf8: &[String],
        persisted_raw: &[String],
    ) -> std::io::Result<Vec<SandboxBinding>> {
        let mut out = Vec::new();
        for dir in self.all_sandbox_dirs(persisted_utf8, persisted_raw) {
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in rd {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    continue;
                }
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let bytes = std::fs::read(&path)?;
                let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{}: {e}", path.display()),
                    )
                })?;
                let Some(obj) = value.as_object() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("{}: expected JSON object", path.display()),
                    ));
                };
                let provider = obj
                    .get("contrib_provider")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                if provider.is_empty() {
                    continue;
                }
                let name = obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let id = obj
                    .get("contrib_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let relay_machine = obj
                    .get(cua_sandbox_core::byoc::DETAIL_RELAY_MACHINE)
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        obj.get("provider_details")
                            .and_then(|d| d.get(cua_sandbox_core::byoc::DETAIL_RELAY_MACHINE))
                            .and_then(|v| v.as_str())
                    })
                    .map(str::trim)
                    .unwrap_or_default();
                out.push(SandboxBinding {
                    name: name.to_string(),
                    provider: provider.to_string(),
                    id: id.to_string(),
                    relay_machine: relay_machine.to_string(),
                });
            }
        }
        Ok(out)
    }

    fn is_id_bound_by_other_sandbox_in(
        &self,
        s: &State,
        provider: &str,
        id: &str,
        pending_sandbox: &str,
    ) -> std::io::Result<bool> {
        let id = id.trim();
        if id.is_empty() {
            return Ok(false);
        }
        let expected_name = pending_sandbox
            .split_once(':')
            .map_or(pending_sandbox, |(_, n)| n)
            .trim();
        let bindings =
            self.scan_sandbox_bindings(&s.sandbox_state_dirs, &s.sandbox_state_dirs_raw)?;
        Ok(bindings.iter().any(|b| {
            b.provider == provider
                && b.id == id
                && (expected_name.is_empty() || b.name != expected_name)
        }))
    }

    /// Whether any local sandbox state file binds `(provider, id)` to a sandbox
    /// other than `pending_sandbox`. Fails closed (`Err`) if state or sandbox
    /// files cannot be read or parsed.
    pub(crate) fn is_id_bound_by_other_sandbox(
        &self,
        provider: &str,
        id: &str,
        pending_sandbox: &str,
    ) -> std::io::Result<bool> {
        let _g = self.lock.lock().expect("cloud state lock");
        let s = self.read()?;
        self.is_id_bound_by_other_sandbox_in(&s, provider, id, pending_sandbox)
    }

    /// Whether a local sandbox state file authoritatively binds `(provider, id)`
    /// to relay `machine`. Fails closed (`Err`) on any read or parse error.
    pub(crate) fn local_sandbox_binds_machine(
        &self,
        provider: &str,
        id: &str,
        machine: &str,
    ) -> std::io::Result<bool> {
        let id = id.trim();
        let machine = machine.trim();
        if id.is_empty() || machine.is_empty() {
            return Ok(false);
        }
        let _g = self.lock.lock().expect("cloud state lock");
        let s = self.read()?;
        let bindings =
            self.scan_sandbox_bindings(&s.sandbox_state_dirs, &s.sandbox_state_dirs_raw)?;
        Ok(bindings
            .iter()
            .any(|b| b.provider == provider && b.id == id && b.relay_machine == machine))
    }

    /// Whether any remaining cloud resource record or active local sandbox state
    /// file (other than `exclude_contrib_id` currently being deleted, or an
    /// Aliyun instance already in `confirmed_deleted` for the active account)
    /// still references relay `machine`. Fails closed (`Err`) on any read or
    /// parse error.
    pub(crate) fn is_machine_in_use_excluding(
        &self,
        provider: &str,
        machine: &str,
        exclude_contrib_id: Option<&str>,
    ) -> std::io::Result<bool> {
        let machine = machine.trim();
        if machine.is_empty() {
            return Ok(false);
        }
        let _g = self.lock.lock().expect("cloud state lock");
        let s = self.read()?;
        if s.resources.iter().any(|r| {
            r.provider == provider
                && r.resource_type != crate::model::RELAY_MACHINE
                && r.machine_id() == Some(machine)
        }) {
            return Ok(true);
        }
        let bindings =
            self.scan_sandbox_bindings(&s.sandbox_state_dirs, &s.sandbox_state_dirs_raw)?;
        let exclude = exclude_contrib_id.map(str::trim).filter(|s| !s.is_empty());
        let conn_account = s
            .connections
            .iter()
            .find(|c| c.provider == provider)
            .map(|c| c.account.trim())
            .filter(|a| !a.is_empty());
        Ok(bindings.iter().any(|b| {
            if b.provider != provider || b.relay_machine != machine {
                return false;
            }
            if exclude.is_some_and(|ex| b.id == ex) {
                return false;
            }
            if provider == "aliyun-ecs"
                && !b.id.is_empty()
                && let Some(acc) = conn_account
                && s.confirmed_deleted.iter().any(|d| {
                    d.provider == provider
                        && !d.resource_type.is_empty()
                        && d.resource_type == "instance"
                        && d.id == b.id
                        && !d.account.is_empty()
                        && d.account == acc
                })
            {
                return false;
            }
            true
        }))
    }

    fn referenced_sandbox_targets(
        &self,
        persisted_dirs: &[String],
        persisted_raw: &[String],
    ) -> std::collections::BTreeSet<(String, String)> {
        let mut out = std::collections::BTreeSet::new();
        for dir in self.all_sandbox_dirs(persisted_dirs, persisted_raw) {
            collect_contrib_targets(&dir, &mut out);
        }
        out
    }

    /// Records provenance for an Aliyun ECS instance credibly confirmed deleted
    /// or absent in a verified account scope. Entries referenced by an existing
    /// local sandbox state file are pinned until that sandbox is cleaned up;
    /// unpinned entries are bounded per provider.
    pub(crate) fn mark_confirmed_deleted(
        &self,
        r: &Resource,
        verified_account: &str,
    ) -> std::io::Result<()> {
        let Some(entry) = Self::deletion_entry(r, verified_account) else {
            return Ok(());
        };
        self.update(|s| self.mark_confirmed_deleted_in(s, entry))
    }

    /// Commit absence and retire the failed row under the same lock, only
    /// while it still belongs to this rollback.
    pub(crate) fn finish_rollback(&self, r: &Resource, account: &str) -> std::io::Result<bool> {
        let removed = self.update(|s| {
            if !s
                .resources
                .iter()
                .any(|x| x.is_failed_create() && x.same_creation(r))
            {
                return false;
            }
            if let Some(entry) = Self::deletion_entry(r, account) {
                self.mark_confirmed_deleted_in(s, entry);
            }
            self.forget_in(s, r);
            true
        })?;
        if removed {
            self.share_spend(&r.provider);
        }
        Ok(removed)
    }

    fn deletion_entry(r: &Resource, verified_account: &str) -> Option<ConfirmedDeletion> {
        if r.provider != "aliyun-ecs"
            || r.resource_type != "instance"
            || r.id.trim().is_empty()
            || r.region.trim().is_empty()
        {
            return None;
        }
        let account = r.account_id().filter(|a| !a.is_empty()).or_else(|| {
            let a = verified_account.trim();
            (!a.is_empty()).then_some(a)
        })?;
        Some(ConfirmedDeletion {
            provider: r.provider.clone(),
            resource_type: r.resource_type.clone(),
            id: r.id.clone(),
            region: r.region.trim().to_string(),
            account: account.to_string(),
            confirmed_at: crate::model::now(),
        })
    }

    fn mark_confirmed_deleted_in(&self, s: &mut State, entry: ConfirmedDeletion) {
        let pinned =
            self.referenced_sandbox_targets(&s.sandbox_state_dirs, &s.sandbox_state_dirs_raw);
        s.confirmed_deleted.retain(|d| {
            !(d.provider == entry.provider
                && (d.resource_type.is_empty() || d.resource_type == entry.resource_type)
                && d.id == entry.id)
        });
        s.confirmed_deleted.push(entry);
        // Bound unpinned entries per provider while keeping entries that
        // still have a local sandbox state file awaiting cleanup.
        let mut unpinned_per_provider: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut keep_flags = vec![false; s.confirmed_deleted.len()];
        for (idx, d) in s.confirmed_deleted.iter().enumerate().rev() {
            let is_pinned = pinned.contains(&(d.provider.clone(), d.id.clone()));
            if is_pinned {
                keep_flags[idx] = true;
            } else {
                let count = unpinned_per_provider.entry(d.provider.clone()).or_default();
                if *count < MAX_CONFIRMED_DELETED {
                    *count += 1;
                    keep_flags[idx] = true;
                }
            }
        }
        let mut idx = 0;
        s.confirmed_deleted.retain(|_| {
            let keep = keep_flags[idx];
            idx += 1;
            keep
        });
    }

    /// Returns a provenance [`Resource`] if `(provider, resource_type, id)` was
    /// previously confirmed deleted/absent in the connection's exact bound
    /// account scope (never matching empty accounts, other types, or other
    /// providers).
    pub(crate) fn confirmed_deletion(
        &self,
        provider: &str,
        resource_type: &str,
        id: &str,
        conn: &Connection,
    ) -> std::io::Result<Option<Resource>> {
        let id = id.trim();
        let conn_acc = conn.account.trim();
        if id.is_empty() || conn_acc.is_empty() || resource_type.is_empty() {
            return Ok(None);
        }
        let _g = self.lock.lock().expect("cloud state lock");
        let s = self.read()?;
        let found = s.confirmed_deleted.iter().rev().find(|d| {
            d.provider == provider
                && !d.resource_type.is_empty()
                && d.resource_type == resource_type
                && d.id == id
                && !d.account.is_empty()
                && d.account == conn_acc
                && !d.region.trim().is_empty()
        });
        Ok(found.map(|d| {
            let mut r = Resource {
                provider: d.provider.clone(),
                resource_type: d.resource_type.clone(),
                id: d.id.clone(),
                region: d.region.clone(),
                ..Default::default()
            };
            r.extra
                .insert(crate::model::RESOURCE_ACCOUNT.into(), d.account.clone());
            r
        }))
    }

    /// Forgets `r`. What a machine that was created cost this month is
    /// kept in the month's spend ([`Store::spent_month`]).
    pub fn forget(&self, r: &Resource) -> std::io::Result<()> {
        self.forget_quietly(r)?;
        self.share_spend(&r.provider);
        Ok(())
    }

    fn forget_quietly(&self, r: &Resource) -> std::io::Result<()> {
        self.update(|s| self.forget_in(s, r))
    }

    fn forget_in(&self, s: &mut State, r: &Resource) {
        let is_concrete_aliyun_instance =
            r.provider == "aliyun-ecs" && r.resource_type == "instance" && !r.id.is_empty();
        let matches = |x: &Resource| {
            if is_concrete_aliyun_instance && x.id.is_empty() {
                false
            } else {
                x.same_identity(r)
            }
        };
        let t = crate::model::now();
        let gone: Vec<Resource> = s.resources.iter().filter(|x| matches(x)).cloned().collect();
        s.resources.retain(|x| !matches(x));
        for g in gone.iter().filter(|g| !g.pending()) {
            // Its run, for `cloud_cost` (a record, not a gate).
            if let Some(u) = crate::usage::Usage::of(g, t)
                && let Err(e) = self.usage.append(&u)
            {
                tracing::warn!(path = %self.usage.path().display(), "cloud usage not written: {e}");
            }
            let cost = crate::limits::cost_this_month(g, t);
            if cost > 0.0 {
                let month = crate::limits::month_key(t);
                let e = s.spent.entry(g.provider.clone()).or_default();
                if e.month != month {
                    *e = Spent { month, usd: 0.0 };
                }
                e.usd += cost;
            }
        }
    }

    /// The estimated US dollars machines Cua created on `provider` cost
    /// this calendar month (UTC) up to `now`: the recorded ones' runtime
    /// at list price plus what the forgotten ones cost.
    pub fn spent_month(&self, provider: &str, now: u64) -> std::io::Result<f64> {
        let _g = self.lock.lock().expect("cloud state lock");
        let s = self.read()?;
        let month = crate::limits::month_key(now);
        let closed = s
            .spent
            .get(provider)
            .filter(|e| e.month == month)
            .map_or(0.0, |e| e.usd);
        let open: f64 = s
            .resources
            .iter()
            .filter(|r| r.provider == provider)
            .map(|r| crate::limits::cost_this_month(r, now))
            .sum();
        Ok(closed + open)
    }
}

fn encode_raw_dir(dir: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use base64::Engine as _;
        use std::os::unix::ffi::OsStrExt as _;
        Some(base64::engine::general_purpose::STANDARD.encode(dir.as_os_str().as_bytes()))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

fn decode_raw_dir(encoded: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use base64::Engine as _;
        use std::os::unix::ffi::OsStringExt as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?;
        if bytes.is_empty() {
            return None;
        }
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        let _ = encoded;
        None
    }
}

/// Writes `bytes` to `path` (0600) through a temporary file and a rename.
fn collect_contrib_targets(dir: &Path, out: &mut std::collections::BTreeSet<(String, String)>) {
    let state_store = cua_sandbox_core::state::StateStore::new(dir);
    for s in state_store.list_all() {
        let cua_sandbox_core::state::SandboxState::Local(l) = s else {
            continue;
        };
        if let (Some(provider), Some(id)) = (
            l.extra.get("contrib_provider").and_then(|v| v.as_str()),
            l.extra.get("contrib_id").and_then(|v| v.as_str()),
        ) && !provider.is_empty()
            && !id.is_empty()
        {
            out.insert((provider.to_string(), id.to_string()));
        }
    }
}

fn dir_has_contrib_sandboxes(dir: &Path) -> bool {
    let mut found = std::collections::BTreeSet::new();
    collect_contrib_targets(dir, &mut found);
    !found.is_empty()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().expect("state dir");
    std::fs::create_dir_all(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        use std::io::Write as _;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_survive_a_reopen_and_pending_ones_resolve_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let owner = s.owner_id().unwrap();
        assert_eq!(owner.len(), 16);
        assert_eq!(Store::new(dir.path()).owner_id().unwrap(), owner);

        let mut r = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            name: "cua-space-1".into(),
            ..Default::default()
        };
        s.record(r.clone()).unwrap();
        assert!(s.resources().unwrap()[0].pending());
        r.id = "i-1".into();
        s.record(r.clone()).unwrap();
        let all = Store::new(dir.path()).resources().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, "i-1");
        s.forget(&r).unwrap();
        assert!(s.resources().unwrap().is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(s.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn who_started_a_machine_is_kept_from_its_first_record() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let mut r = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            name: "cua-space-2".into(),
            ..Default::default()
        };
        r.extra
            .insert(crate::model::STARTED_BY.into(), "researcher".into());
        s.record(r.clone()).unwrap();
        // Later updates (its id, its state) never change who started it.
        r.extra.remove(crate::model::STARTED_BY);
        r.id = "i-2".into();
        s.record(r).unwrap();
        let all = s.resources().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].extra[crate::model::STARTED_BY], "researcher");
        assert_eq!(all[0].wire(crate::model::now()).started_by, "researcher");
        // A record with no word at all gets one (the caller, else `user`).
        s.record(Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            name: "cua-space-3".into(),
            ..Default::default()
        })
        .unwrap();
        let fresh = s.resources().unwrap();
        assert!(!fresh[1].extra[crate::model::STARTED_BY].is_empty());
        // A record from before cua knew who started machines stays unknown
        // when it is updated (an older home is written back unchanged).
        let mut old = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            name: "cua-space-4".into(),
            ..Default::default()
        };
        s.update(|st| st.resources.push(old.clone())).unwrap();
        old.id = "i-4".into();
        s.record(old).unwrap();
        let all = s.resources().unwrap();
        let four = all.iter().find(|r| r.name == "cua-space-4").unwrap();
        assert!(!four.extra.contains_key(crate::model::STARTED_BY));
    }

    #[test]
    fn forgotten_machines_keep_counting_toward_the_month() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let t = crate::model::now();
        let mut r = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            id: "i-1".into(),
            created: t.saturating_sub(1800).max(crate::limits::month_start(t)),
            ..Default::default()
        };
        r.extra.insert("usd_per_hour".into(), "2.0".into());
        s.record(r.clone()).unwrap();
        let open = s.spent_month("aws", t).unwrap();
        assert!(open > 0.0 && open <= 1.0 + 1e-6, "{open}");
        s.forget(&r).unwrap();
        let closed = s.spent_month("aws", crate::model::now()).unwrap();
        assert!((closed - open).abs() < 0.01, "{closed} vs {open}");
        assert_eq!(s.spent_month("gcp", t).unwrap(), 0.0);
        // A pending record (never created) costs nothing when forgotten.
        let p = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            name: "cua-aws-x".into(),
            created: t,
            ..Default::default()
        };
        s.record(p.clone()).unwrap();
        s.forget(&p).unwrap();
        assert!((s.spent_month("aws", crate::model::now()).unwrap() - closed).abs() < 0.01);
    }

    #[test]
    fn todays_state_files_read_unchanged() {
        // A state.json as clients before federation wrote it.
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        std::fs::create_dir_all(s.path().parent().unwrap()).unwrap();
        std::fs::write(s.path(), include_str!("../tests/fixtures/state-v0.json")).unwrap();
        let c = s.connection("aws").unwrap().unwrap();
        assert_eq!(c.auth, crate::model::Auth::Cli);
        assert_eq!(c.budget_usd_month, None);
        assert_eq!(c.max_size, None);
        assert_eq!(c.profile, "cua-byoc-sandbox");
        assert_eq!(c.region, "us-west-2");
        assert_eq!(c.ttl_hours, 8);
        assert_eq!(s.resources().unwrap().len(), 1);
        assert_eq!(s.owner_id().unwrap(), "0123456789abcdef");
        // Written back, a CLI connection looks as it did (no new keys).
        s.connect(c.clone()).unwrap();
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(!text.contains("\"auth\""), "{text}");
        assert!(!text.contains("budget_usd_month"), "{text}");
        assert!(!text.contains("\"spent\""), "{text}");
    }

    #[test]
    fn federated_connections_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let c = Connection {
            provider: "aws".into(),
            region: "us-west-2".into(),
            extras: crate::model::ConnectionExtras {
                auth: crate::model::Auth::aws(
                    "conn_1",
                    "arn:aws:iam::123456789012:role/cua-spaces",
                ),
                budget_usd_month: Some(200.0),
                max_size: Some(crate::model::MaxSize {
                    vcpu: 4,
                    mem_gib: 16,
                    disk_gib: None,
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        s.connect(c.clone()).unwrap();
        assert_eq!(
            Store::new(dir.path()).connection("aws").unwrap().unwrap(),
            c
        );
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(text.contains("\"kind\": \"oidc\""), "{text}");
    }

    /// What cua 0.7 and 0.8 do to state.json: keep only the keys they know.
    fn as_an_older_cua_writes_it(s: &Store) {
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(s.path()).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.retain(|k, _| ["owner_id", "connections", "resources"].contains(&k.as_str()));
        for c in o["connections"].as_array_mut().unwrap() {
            c.as_object_mut().unwrap().retain(|k, _| {
                [
                    "provider",
                    "profile",
                    "region",
                    "zone",
                    "project",
                    "environment",
                    "account",
                    "ttl_hours",
                    "connected_at",
                ]
                .contains(&k.as_str())
            });
        }
        std::fs::write(s.path(), serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    }

    fn oidc_link() -> Connection {
        Connection {
            provider: "aws".into(),
            region: "us-west-2".into(),
            account: "123456789012".into(),
            connected_at: "2026-10-24T10:00:00Z".into(),
            extras: crate::model::ConnectionExtras {
                auth: crate::model::Auth::aws(
                    "conn_1",
                    "arn:aws:iam::123456789012:role/cua-spaces",
                ),
                budget_usd_month: Some(200.0),
                max_size: Some(crate::model::MaxSize {
                    vcpu: 4,
                    mem_gib: 16,
                    disk_gib: None,
                }),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn a_federated_link_survives_an_older_cua_writing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let cli = Connection {
            provider: "hetzner".into(),
            region: "nbg1".into(),
            account: "my-project".into(),
            connected_at: "2026-10-20T10:00:00Z".into(),
            extras: crate::model::ConnectionExtras {
                budget_usd_month: Some(50.0),
                ..Default::default()
            },
            ..Default::default()
        };
        s.connect(oidc_link()).unwrap();
        s.connect(cli.clone()).unwrap();
        // On disk the federated link names a profile no config has, so an
        // older cua refuses it instead of using the default profile.
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(text.contains(FEDERATED_PROFILE), "{text}");
        assert!(s.links_path().exists());

        as_an_older_cua_writes_it(&s);
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(!text.contains("\"auth\"") && !text.contains("budget_usd_month"));
        let back = Store::new(dir.path());
        assert_eq!(back.connection("aws").unwrap().unwrap(), oidc_link());
        assert_eq!(back.connection("hetzner").unwrap().unwrap(), cli);
        // The next write by this cua puts the keys back in state.json.
        back.record(Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            id: "i-1".into(),
            ..Default::default()
        })
        .unwrap();
        let text = std::fs::read_to_string(s.path()).unwrap();
        assert!(text.contains("\"kind\": \"oidc\"") && text.contains("budget_usd_month"));
    }

    #[test]
    fn a_link_an_older_cua_made_again_is_left_as_it_made_it() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        s.connect(oidc_link()).unwrap();
        as_an_older_cua_writes_it(&s);
        // The older cua links AWS again with a profile: a new link.
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(s.path()).unwrap()).unwrap();
        v["connections"][0]["profile"] = "work".into();
        v["connections"][0]["connected_at"] = "2026-10-25T09:00:00Z".into();
        std::fs::write(s.path(), serde_json::to_vec(&v).unwrap()).unwrap();
        let c = s.connection("aws").unwrap().unwrap();
        assert_eq!(c.auth, crate::model::Auth::Cli);
        assert_eq!((c.profile.as_str(), c.budget_usd_month), ("work", None));
        // Disconnected by the older cua: nothing comes back, and the
        // sidecar goes with the next write.
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(s.path()).unwrap()).unwrap();
        v["connections"] = serde_json::json!([]);
        std::fs::write(s.path(), serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(s.connections().unwrap().is_empty());
        s.owner_id().unwrap();
        assert!(!s.links_path().exists());
    }

    #[test]
    fn the_months_closed_spend_survives_an_older_cua() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let t = crate::model::now();
        let mut r = Resource {
            provider: "aws".into(),
            resource_type: "instance".into(),
            id: "i-1".into(),
            created: t.saturating_sub(3600).max(crate::limits::month_start(t)),
            ..Default::default()
        };
        r.extra.insert("usd_per_hour".into(), "2.0".into());
        s.record(r.clone()).unwrap();
        s.forget(&r).unwrap();
        let spent = s.spent_month("aws", t).unwrap();
        assert!(spent > 0.0);
        as_an_older_cua_writes_it(&s);
        assert!((Store::new(dir.path()).spent_month("aws", t).unwrap() - spent).abs() < 1e-9);
    }

    #[test]
    fn one_connection_per_provider() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        for region in ["us-east-1", "us-west-2"] {
            s.connect(Connection {
                provider: "aws".into(),
                region: region.into(),
                ..Default::default()
            })
            .unwrap();
        }
        assert_eq!(s.connections().unwrap().len(), 1);
        assert_eq!(s.connection("aws").unwrap().unwrap().region, "us-west-2");
        assert!(s.disconnect("aws").unwrap());
        assert!(!s.disconnect("aws").unwrap());
    }

    #[test]
    fn distinct_ids_with_same_name_do_not_overwrite_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let sg1 = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "security_group".into(),
            id: "sg-1".into(),
            name: "cua-sandboxes-owner1".into(),
            region: "cn-hangzhou".into(),
            ..Default::default()
        };
        let sg2 = Resource {
            id: "sg-2".into(),
            ..sg1.clone()
        };
        s.record(sg1.clone()).unwrap();
        s.record(sg2.clone()).unwrap();
        let all = s.resources().unwrap();
        assert_eq!(all.len(), 2);
        let ids: Vec<&str> = all.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["sg-1", "sg-2"]);

        s.forget(&sg1).unwrap();
        let left = s.resources().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, "sg-2");
    }

    #[test]
    fn link_debug_redacts_spacesd_download_url_secrets() {
        let link = Link {
            account: "123456789012".into(),
            extras: crate::model::ConnectionExtras {
                relay_url: Some(
                    "https://ruser:RelayPass99@relay.example.com?token=RelayTok77".into(),
                ),
                spacesd_download_url: Some(
                    "https://user:SuperSecretPass@mirror.example.com/bin/cua-spacesd.exe?sig=SecretSig99#sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .into(),
                ),
                ..Default::default()
            },
            ..Default::default()
        };
        let dbg = format!("{link:?}");
        assert!(!dbg.contains("SuperSecretPass"), "{dbg}");
        assert!(!dbg.contains("SecretSig99"), "{dbg}");
        assert!(!dbg.contains("RelayPass99"), "{dbg}");
        assert!(!dbg.contains("RelayTok77"), "{dbg}");
        assert!(dbg.contains("mirror.example.com"), "{dbg}");
        assert!(dbg.contains("relay.example.com"), "{dbg}");
    }

    #[test]
    fn link_json_is_flat_and_byte_compatible() {
        let sample = r#"{
  "account": "123456789012",
  "connected_at": "2026-11-22T00:00:00Z",
  "profile": "",
  "budget_usd_month": 50.0,
  "relay_url": "https://relay.example.com",
  "relay_mode": "static",
  "vpc_id": "vpc-123",
  "vswitch_id": "vsw-456",
  "no_public_ip": true
}"#;
        let link: Link = serde_json::from_str(sample).unwrap();
        assert_eq!(link.vpc_id.as_deref(), Some("vpc-123"));
        assert!(link.no_public_ip);
        let serialized = serde_json::to_string_pretty(&link).unwrap();
        assert_eq!(serialized, sample);
    }

    #[test]
    fn upgrade_pending_rejects_existing_concrete_id_and_missing_pending() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::new(dir.path());
        let first = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "instance".into(),
            id: "i-first".into(),
            name: "cua-aliyun-ecs-first".into(),
            region: "cn-hangzhou".into(),
            machine: "cloud-first".into(),
            sandbox: "aliyun-ecs:first".into(),
            ..Default::default()
        };
        let pending = Resource {
            provider: "aliyun-ecs".into(),
            resource_type: "instance".into(),
            id: String::new(),
            name: "cua-aliyun-ecs-second".into(),
            region: "cn-hangzhou".into(),
            machine: "cloud-second".into(),
            sandbox: "aliyun-ecs:second".into(),
            ..Default::default()
        };
        s.record(first.clone()).unwrap();
        s.record(pending.clone()).unwrap();

        let mut collision = pending.clone();
        collision.id = "i-first".into();
        let err = s.upgrade_pending(&pending, collision).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        let rows = s.resources().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .any(|r| r.id == "i-first" && r.machine == "cloud-first")
        );
        assert!(
            rows.iter()
                .any(|r| r.id.is_empty() && r.name == pending.name)
        );

        let mut valid = pending.clone();
        valid.id = "i-second".into();
        s.upgrade_pending(&pending, valid.clone()).unwrap();
        let err = s.upgrade_pending(&pending, valid).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
