//! Persistence. Keyspaces:
//!
//! | keyspace | key | value |
//! |---|---|---|
//! | `entries` | entry DID | [`Entry`] |
//! | `status` | `revocation` / `suspension` / `next` | [`Bitstring`] / `u32` |
//! | `credentials` | credential `id` | entry DID |
//! | `audit` | `<rfc3339>:<uuid>` | [`AuditEvent`] |
//! | `groups` | `<member DID>\u{0}<role>` | [`RegisteredGroup`] |
//! | `memberships` | parent network DID | [`Membership`](crate::memberships::Membership) |
//! | `broadcasts` | message id | [`BroadcastRecord`](crate::broadcast::BroadcastRecord) |
//! | `relay_seen` | message id | first-seen time |
//! | `outbox` | `<message id>\u{0}<group>` | [`OutboxItem`](crate::broadcast::OutboxItem) |
//! | `accepted_ids` | Trust Task document `id` | [`AcceptedId`](crate::tasks::accepted::AcceptedId) |
//! | `oob` | `oob_req:<request id>`, `delegation:<browser key>` | `auth/oob` sign-in requests and the delegations `redeem` arms (`vti_oob_server`) |

use std::path::Path;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vti_common::config::StoreConfig;
use vti_common::error::AppError;
use vti_common::store::{KeyspaceHandle, Store};
use vti_vtn::groups::RegisteredGroup;
use vti_vtn::lifecycle::Event;
use vti_vtn::model::{Entry, EntryState, StatusIndex};
use vti_vtn::status::{Bitstring, LIST_BITS, Purpose};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct AuditEvent {
    pub at: DateTime<Utc>,
    pub did: String,
    pub event: Event,
    pub to: EntryState,
    /// `admin` for network-side actions, the party's DID for its own.
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone)]
pub struct VtnStore {
    entries: KeyspaceHandle,
    status: KeyspaceHandle,
    credentials: KeyspaceHandle,
    audit: KeyspaceHandle,
    groups: KeyspaceHandle,
    memberships: KeyspaceHandle,
    broadcasts: KeyspaceHandle,
    relay_seen: KeyspaceHandle,
    outbox: KeyspaceHandle,
    accepted_ids: KeyspaceHandle,
    oob: KeyspaceHandle,
    registry: KeyspaceHandle,
}

const NEXT_INDEX: &str = "next";

/// The `status` key the readiness probe writes and reads back. Nothing iterates `status`,
/// so the probe's value sits beside the lists without being mistaken for one.
const READY_PROBE: &str = "ready-probe";

/// The longest key this service will hand the store, in bytes.
///
/// The store (`fjall`/`lsm-tree`) asserts that a key is non-empty and under 64 KiB, and an
/// assertion failure there panics inside the store and poisons it: every later operation
/// fails and the failed write is replayed at startup (SEC-4254). Keys here come from DIDs,
/// credential ids and message ids that callers choose, so the bound is checked before the
/// store sees the key, and an unusable key is a refused request instead of an outage.
pub const MAX_KEY_LEN: usize = 8 * 1024;

/// Refuse a key the store cannot hold: empty, or longer than [`MAX_KEY_LEN`].
pub fn check_key(key: &[u8]) -> Result<(), AppError> {
    if key.is_empty() {
        Err(AppError::Validation(
            "an empty identifier is not accepted".into(),
        ))
    } else if key.len() > MAX_KEY_LEN {
        Err(AppError::Validation(format!(
            "an identifier longer than {MAX_KEY_LEN} bytes is not accepted"
        )))
    } else {
        Ok(())
    }
}

impl VtnStore {
    pub fn open(dir: &Path) -> Result<Self, AppError> {
        let store = Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })?;
        Ok(Self {
            entries: store.keyspace("entries")?,
            status: store.keyspace("status")?,
            credentials: store.keyspace("credentials")?,
            audit: store.keyspace("audit")?,
            groups: store.keyspace("groups")?,
            memberships: store.keyspace("memberships")?,
            broadcasts: store.keyspace("broadcasts")?,
            relay_seen: store.keyspace("relay_seen")?,
            outbox: store.keyspace("outbox")?,
            accepted_ids: store.keyspace("accepted_ids")?,
            oob: store.keyspace("oob")?,
            registry: store.keyspace("registry")?,
        })
    }

    /// Readiness: the store's own health check, then a write and a read-back of a fresh
    /// value. A read alone keeps succeeding on a store that a panic has poisoned for writes,
    /// which is how one malformed request used to leave `/health/ready` green while every
    /// Trust Task failed.
    pub async fn ping(&self) -> Result<(), AppError> {
        self.status.probe().await?;
        let nonce = uuid::Uuid::new_v4().to_string();
        self.status.insert(READY_PROBE, &nonce).await?;
        match self.status.get::<String>(READY_PROBE).await? {
            Some(read) if read == nonce => Ok(()),
            _ => Err(AppError::Internal(
                "readiness: the probe value did not read back".into(),
            )),
        }
    }

    pub async fn entry(&self, did: &str) -> Result<Option<Entry>, AppError> {
        check_key(did.as_bytes())?;
        self.entries.get(did).await
    }

    pub async fn put_entry(&self, entry: &Entry) -> Result<(), AppError> {
        check_key(entry.did.as_bytes())?;
        self.entries.insert(entry.did.as_str(), entry).await
    }

    pub async fn entries(&self) -> Result<Vec<Entry>, AppError> {
        self.entries
            .prefix_iter_raw(Vec::new())
            .await?
            .into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(AppError::from))
            .collect()
    }

    /// Allocate the next status-list index. Callers hold the network's write lock.
    pub async fn allocate_status_index(&self) -> Result<StatusIndex, AppError> {
        let next: u32 = self.status.get(NEXT_INDEX).await?.unwrap_or(0);
        if next as usize >= LIST_BITS {
            return Err(AppError::Internal("status list is full".into()));
        }
        self.status.insert(NEXT_INDEX, &(next + 1)).await?;
        Ok(next)
    }

    pub async fn status_list(&self, purpose: Purpose) -> Result<Bitstring, AppError> {
        Ok(self.status.get(purpose.as_str()).await?.unwrap_or_default())
    }

    pub async fn set_status(
        &self,
        purpose: Purpose,
        index: StatusIndex,
        value: bool,
    ) -> Result<(), AppError> {
        let mut bits = self.status_list(purpose).await?;
        bits.set(index, value)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        self.status.insert(purpose.as_str(), &bits).await
    }

    pub async fn index_credential(&self, id: &str, did: &str) -> Result<(), AppError> {
        check_key(id.as_bytes())?;
        self.credentials.insert(id, &did.to_string()).await
    }

    pub async fn credential_owner(&self, id: &str) -> Result<Option<String>, AppError> {
        check_key(id.as_bytes())?;
        self.credentials.get(id).await
    }

    pub async fn append_audit(&self, event: &AuditEvent) -> Result<(), AppError> {
        let key = format!("{}:{}", event.at.to_rfc3339(), uuid::Uuid::new_v4());
        self.audit.insert(key, event).await
    }

    pub async fn audit(&self) -> Result<Vec<AuditEvent>, AppError> {
        self.audit
            .prefix_iter_raw(Vec::new())
            .await?
            .into_iter()
            .map(|(_, v)| serde_json::from_slice(&v).map_err(AppError::from))
            .collect()
    }

    // ------------------------------------------------------------- groups

    fn group_key(member: &str, role: &str) -> Vec<u8> {
        let mut key = member.as_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(role.as_bytes());
        key
    }

    pub async fn put_group(&self, group: &RegisteredGroup) -> Result<(), AppError> {
        let key = Self::group_key(&group.member, &group.role);
        check_key(&key)?;
        self.groups.insert(key, group).await
    }

    pub async fn group(
        &self,
        member: &str,
        role: &str,
    ) -> Result<Option<RegisteredGroup>, AppError> {
        let key = Self::group_key(member, role);
        check_key(&key)?;
        self.groups.get(key).await
    }

    pub async fn remove_group(&self, member: &str, role: &str) -> Result<(), AppError> {
        let key = Self::group_key(member, role);
        check_key(&key)?;
        self.groups.remove(key).await
    }

    pub async fn groups(&self) -> Result<Vec<RegisteredGroup>, AppError> {
        all(&self.groups, Vec::new()).await
    }

    pub async fn groups_of(&self, member: &str) -> Result<Vec<RegisteredGroup>, AppError> {
        let mut prefix = member.as_bytes().to_vec();
        prefix.push(0);
        all(&self.groups, prefix).await
    }

    // -------------------------------------------------------- memberships

    pub async fn put_membership<V: serde::Serialize>(
        &self,
        parent: &str,
        m: &V,
    ) -> Result<(), AppError> {
        check_key(parent.as_bytes())?;
        self.memberships.insert(parent, m).await
    }

    pub async fn membership<V: DeserializeOwned + Send + 'static>(
        &self,
        parent: &str,
    ) -> Result<Option<V>, AppError> {
        check_key(parent.as_bytes())?;
        self.memberships.get(parent).await
    }

    pub async fn memberships<V: DeserializeOwned>(&self) -> Result<Vec<V>, AppError> {
        all(&self.memberships, Vec::new()).await
    }

    // --------------------------------------------------------- broadcasts

    pub async fn put_broadcast<V: serde::Serialize>(
        &self,
        id: &str,
        record: &V,
    ) -> Result<(), AppError> {
        check_key(id.as_bytes())?;
        self.broadcasts.insert(id, record).await
    }

    pub async fn broadcast<V: DeserializeOwned + Send + 'static>(
        &self,
        id: &str,
    ) -> Result<Option<V>, AppError> {
        check_key(id.as_bytes())?;
        self.broadcasts.get(id).await
    }

    pub async fn broadcasts<V: DeserializeOwned>(&self) -> Result<Vec<V>, AppError> {
        all(&self.broadcasts, Vec::new()).await
    }

    fn outbox_key(message: &str, group: &str) -> Vec<u8> {
        let mut key = message.as_bytes().to_vec();
        key.push(0);
        key.extend_from_slice(group.as_bytes());
        key
    }

    pub async fn put_outbox<V: serde::Serialize>(
        &self,
        message: &str,
        group: &str,
        item: &V,
    ) -> Result<(), AppError> {
        let key = Self::outbox_key(message, group);
        check_key(&key)?;
        self.outbox.insert(key, item).await
    }

    pub async fn remove_outbox(&self, message: &str, group: &str) -> Result<(), AppError> {
        let key = Self::outbox_key(message, group);
        check_key(&key)?;
        self.outbox.remove(key).await
    }

    pub async fn outbox<V: DeserializeOwned>(&self) -> Result<Vec<V>, AppError> {
        all(&self.outbox, Vec::new()).await
    }

    /// Record `id` as seen. `false` if it had been seen already.
    pub async fn first_sighting(&self, id: &str) -> Result<bool, AppError> {
        check_key(id.as_bytes())?;
        self.relay_seen
            .insert_if_absent(id, &chrono::Utc::now())
            .await
    }

    /// The accepted-document-id record (`crate::tasks::accepted`). Its keys are document ids,
    /// held to [`crate::tasks::accepted::is_acceptable_document_id`] (VTI's rule, applied by the
    /// spine and again by the claim) before they get here.
    pub fn accepted_ids(&self) -> &KeyspaceHandle {
        &self.accepted_ids
    }

    /// The trust-registry projection: what was written, and the last reconcile
    /// (`crate::registry`).
    pub fn registry(&self) -> &KeyspaceHandle {
        &self.registry
    }

    /// Browser sign-in requests and the delegations they arm (`crate::tasks::oob`).
    pub fn oob(&self) -> &KeyspaceHandle {
        &self.oob
    }
}

async fn all<V: DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: Vec<u8>,
) -> Result<Vec<V>, AppError> {
    ks.prefix_iter_raw(prefix)
        .await?
        .into_iter()
        .map(|(_, v)| serde_json::from_slice(&v).map_err(AppError::from))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_the_store_cannot_hold_are_refused() {
        assert!(check_key(b"did:example:a").is_ok());
        assert!(check_key(&vec![b'x'; MAX_KEY_LEN]).is_ok());
        assert!(matches!(check_key(b""), Err(AppError::Validation(_))));
        assert!(matches!(
            check_key(&vec![b'x'; MAX_KEY_LEN + 1]),
            Err(AppError::Validation(_))
        ));
    }

    /// An empty id from a caller is a refused request, never a panic inside the store.
    #[tokio::test]
    async fn empty_keys_never_reach_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = VtnStore::open(dir.path()).unwrap();
        assert!(store.index_credential("", "did:example:a").await.is_err());
        assert!(store.first_sighting("").await.is_err());
        assert!(store.put_broadcast("", &1u8).await.is_err());
        assert!(store.put_membership("", &1u8).await.is_err());
        assert!(store.entry("").await.is_err());
        store.ping().await.expect("the store is still writable");
    }
}
