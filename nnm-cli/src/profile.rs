//! The NNM profile: the operator's admin identity and the networks it administers.
//!
//! Kept at `$NNM_HOME/profile.json` (default `~/.nnm/profile.json`), owner-only.
//!
//! **Assumption A11:** the admin key's private half is kept in the OS credential store
//! (Keychain, Credential Manager, or the DBus Secret Service), through `vti-secrets`'
//! keyring store, as PNM and CNM keep theirs. The profile records only the admin DID, its
//! key id and the keyring entry's account. A profile written by an older `nnm`, with the key
//! inline, is moved into the keyring on the next run and the key removed from the file.
//!
//! A host with no credential store can keep the key in the profile file instead, but only
//! on an explicit opt-in (`--plaintext-admin-key`, or `VTI_SECURE_STORE=file`, the workspace
//! override PNM and CNM honour). Every use of a key held that way prints a warning.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use vti_secrets::SeedStore;
use vti_vtn::identity::Identity;

/// The keyring service the admin keys are filed under. One entry per key, named by its
/// key id.
pub const KEYRING_SERVICE: &str = "nnm-admin-key";

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminKey>,
    #[serde(default)]
    pub networks: BTreeMap<String, NetworkRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_network: Option<String>,
}

/// The operator's admin DID and where its Ed25519 key is. A `did:key` the NNM generated, or
/// a DID a VTA minted and the operator imported.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AdminKey {
    pub did: String,
    pub key_id: String,
    /// The keyring entry (under [`KEYRING_SERVICE`]) that holds the private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_account: Option<String>,
    /// The private key inline: only on the plaintext opt-in, or in a profile an older `nnm`
    /// wrote, until it is migrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_multibase: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct NetworkRef {
    pub url: String,
    pub did: String,
}

/// A fresh admin key: the DID, its key id and the multibase private key, not yet stored.
pub struct NewAdminKey {
    pub did: String,
    pub key_id: String,
    pub private_key_multibase: String,
}

impl NewAdminKey {
    pub fn generate() -> anyhow::Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("random seed: {e}"))?;
        let identity = Identity::from_ed25519_seed(&seed);
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(
            Some(identity.verification_method()),
            Some(&seed),
        );
        Ok(Self {
            did: identity.did().to_string(),
            key_id: identity.verification_method().to_string(),
            private_key_multibase: secret
                .get_private_keymultibase()
                .map_err(|e| anyhow::anyhow!("encode key: {e}"))?,
        })
    }

    /// Refuse a key that does not belong to the DID: the key id must be the DID's, and for a
    /// `did:key` the private key must be the one the DID encodes. Another method's DID
    /// document is not resolved here; the network refuses a wrong key's signatures.
    pub fn check(&self) -> anyhow::Result<()> {
        identity(&self.did, &self.key_id, &self.private_key_multibase)?;
        if self.did.starts_with("did:key:") {
            let secret = affinidi_secrets_resolver::secrets::Secret::from_multibase(
                &self.private_key_multibase,
                Some(&self.key_id),
            )
            .map_err(|e| anyhow::anyhow!("admin key: {e}"))?;
            if vti_vtn::did_key::did_from_ed25519(secret.get_public_bytes()) != self.did {
                anyhow::bail!("admin key: the private key is not the key of {}", self.did);
            }
        }
        Ok(())
    }
}

fn identity(did: &str, key_id: &str, private_key_multibase: &str) -> anyhow::Result<Identity> {
    Identity::from_private_key_multibase(did, key_id, private_key_multibase)
        .map_err(|e| anyhow::anyhow!("admin key: {e}"))
}

/// Opens the keyring entry for one account.
pub type EntryFactory = Arc<dyn Fn(&str) -> Box<dyn SeedStore> + Send + Sync>;

/// Where admin keys are kept, as this run was told.
pub struct KeyStore {
    /// The OS credential store, when it could be opened. Read even on the plaintext opt-in,
    /// so a key already in the keyring stays usable.
    secure: Option<EntryFactory>,
    /// Why `secure` is `None`, for the error that needs it.
    unavailable: Option<String>,
    /// The operator chose plaintext storage explicitly.
    plaintext: bool,
}

impl KeyStore {
    /// The OS credential store, or the plaintext opt-in if `plaintext_flag` is set or
    /// `VTI_SECURE_STORE=file`. An unrecognised `VTI_SECURE_STORE` is an error, not a default.
    pub fn from_environment(plaintext_flag: bool) -> anyhow::Result<Self> {
        use vta_sdk::secure_store::{SecureStore, override_from_env};
        let env = override_from_env().map_err(|msg| anyhow::anyhow!(msg))?;
        let plaintext = plaintext_flag || env == Some(SecureStore::File);
        let (secure, unavailable) = os_store();
        Ok(Self {
            secure,
            unavailable,
            plaintext,
        })
    }

    /// A store over the given keyring entries (tests).
    #[cfg(test)]
    fn with_entries(entries: Option<EntryFactory>, plaintext: bool) -> Self {
        Self {
            secure: entries,
            unavailable: Some("no credential store in this test".into()),
            plaintext,
        }
    }

    pub fn plaintext(&self) -> bool {
        self.plaintext
    }

    fn entry(&self, account: &str) -> anyhow::Result<Box<dyn SeedStore>> {
        match &self.secure {
            Some(open) => Ok(open(account)),
            None => Err(anyhow::anyhow!(
                "{}\n\nOr keep the admin key in the profile file in plaintext, accepting that \
                 anyone who can read it can act as the administrator: pass \
                 --plaintext-admin-key.",
                self.unavailable
                    .as_deref()
                    .unwrap_or("the OS credential store is unavailable")
            )),
        }
    }
}

#[cfg(feature = "keyring")]
fn os_store() -> (Option<EntryFactory>, Option<String>) {
    match vta_sdk::keyring_init::install_default_store() {
        Ok(()) => (
            Some(Arc::new(|account: &str| {
                Box::new(vti_secrets::seed_store::KeyringSeedStore::new(
                    KEYRING_SERVICE,
                    account,
                )) as Box<dyn SeedStore>
            })),
            None,
        ),
        Err(e) => (
            None,
            Some(vta_sdk::secure_store::unavailable_message("nnm", &e)),
        ),
    }
}

#[cfg(not(feature = "keyring"))]
fn os_store() -> (Option<EntryFactory>, Option<String>) {
    (
        None,
        Some(
            "this nnm was built without the `keyring` feature, so it has no OS credential store"
                .into(),
        ),
    )
}

/// The warning printed at every use of a key kept in plaintext.
pub fn plaintext_warning(did: &str, path: &Path) -> String {
    format!(
        "WARNING: the NNM admin private key for {did} is stored in PLAINTEXT in {}. Anyone who \
         can read that file, or a backup or sync of it, can sign as this network administrator. \
         Run nnm without --plaintext-admin-key (and without VTI_SECURE_STORE=file) on a host \
         with an OS credential store to move it into the keyring.",
        path.display()
    )
}

pub fn default_path() -> PathBuf {
    if let Ok(home) = std::env::var("NNM_HOME") {
        return PathBuf::from(home).join("profile.json");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".nnm").join("profile.json")
}

impl Profile {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let profile: Self =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        #[cfg(unix)]
        if profile
            .admin
            .as_ref()
            .is_some_and(|a| a.private_key_multibase.is_some())
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                eprintln!(
                    "WARNING: {} holds a private key and is readable by other users (mode \
                     {:o}); run `chmod 600 {}`.",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
            }
        }
        Ok(profile)
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // Directories this creates are owner-only; an existing one is left as it is.
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp)
                .with_context(|| format!("writing {}", tmp.display()))?;
            file.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn admin(&self) -> anyhow::Result<&AdminKey> {
        self.admin
            .as_ref()
            .context("no admin key: run `nnm keys generate` or `nnm keys import`")
    }

    /// The admin identity, its key read from wherever it is kept. A plaintext key is used
    /// only on the opt-in, and with a warning every time.
    pub async fn admin_identity(&self, store: &KeyStore, path: &Path) -> anyhow::Result<Identity> {
        let admin = self.admin()?;
        if let Some(account) = &admin.keyring_account {
            let bytes = store
                .entry(account)?
                .get()
                .await
                .map_err(|e| anyhow::anyhow!("read the admin key from the keyring: {e}"))?
                .filter(|b| !b.is_empty())
                .with_context(|| {
                    format!(
                        "the keyring has no admin key for {} (service {KEYRING_SERVICE}, account \
                         {account}); import it again with `nnm keys import --force`",
                        admin.did
                    )
                })?;
            let multibase = String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("the keyring's admin key is not text"))?;
            return identity(&admin.did, &admin.key_id, &multibase);
        }
        let multibase = admin
            .private_key_multibase
            .as_deref()
            .context("the profile's admin entry has no key; run `nnm keys import --force`")?;
        if !store.plaintext() {
            // `migrate_plaintext_key` runs first on every invocation, so this is reached
            // only if it was skipped.
            anyhow::bail!(
                "the admin key is in plaintext in {}; run nnm again to move it into the keyring, \
                 or pass --plaintext-admin-key to use it where it is",
                path.display()
            );
        }
        eprintln!("{}", plaintext_warning(&admin.did, path));
        identity(&admin.did, &admin.key_id, multibase)
    }

    /// Store `key` as the admin key: in the keyring, or in this file on the plaintext
    /// opt-in. A keyring entry for a replaced key is cleared.
    pub async fn set_admin(
        &mut self,
        key: NewAdminKey,
        store: &KeyStore,
        path: &Path,
    ) -> anyhow::Result<()> {
        key.check()?;
        let previous = self.admin.as_ref().and_then(|a| a.keyring_account.clone());
        let admin = if store.plaintext() {
            eprintln!("{}", plaintext_warning(&key.did, path));
            AdminKey {
                did: key.did,
                key_id: key.key_id,
                keyring_account: None,
                private_key_multibase: Some(key.private_key_multibase),
            }
        } else {
            let account = key.key_id.clone();
            write_keyring(store, &account, &key.private_key_multibase).await?;
            AdminKey {
                did: key.did,
                key_id: key.key_id,
                keyring_account: Some(account),
                private_key_multibase: None,
            }
        };
        let new_account = admin.keyring_account.clone();
        self.admin = Some(admin);
        self.save(path)?;
        if let Some(old) = previous.filter(|old| Some(old) != new_account.as_ref()) {
            clear_keyring(store, &old).await;
        }
        Ok(())
    }

    /// Move a plaintext admin key (from an older `nnm`) into the keyring and remove it from
    /// the file. Nothing to do on the plaintext opt-in or when the key is already there.
    /// Returns whether a key was moved.
    pub async fn migrate_plaintext_key(
        &mut self,
        store: &KeyStore,
        path: &Path,
    ) -> anyhow::Result<bool> {
        if store.plaintext() {
            return Ok(false);
        }
        let Some(admin) = self.admin.as_mut() else {
            return Ok(false);
        };
        let Some(multibase) = admin.private_key_multibase.clone() else {
            return Ok(false);
        };
        // Never file a key under a DID it does not belong to.
        identity(&admin.did, &admin.key_id, &multibase)?;
        let account = admin
            .keyring_account
            .clone()
            .unwrap_or_else(|| admin.key_id.clone());
        write_keyring(store, &account, &multibase)
            .await
            .with_context(|| {
                format!(
                    "{} holds the admin key in plaintext and it could not be moved into the \
                     keyring",
                    path.display()
                )
            })?;
        // Only once the keyring holds a readable copy is the file's copy removed.
        admin.keyring_account = Some(account);
        admin.private_key_multibase = None;
        let did = admin.did.clone();
        self.save(path)?;
        eprintln!(
            "Moved the admin key for {did} from {} into the OS keyring (service \
             {KEYRING_SERVICE}). The profile no longer holds it; older copies of the file \
             (backups, sync) still do.",
            path.display()
        );
        Ok(true)
    }

    /// The network named `name`, or the default one.
    pub fn network(&self, name: Option<&str>) -> anyhow::Result<(&str, &NetworkRef)> {
        let name = name
            .or(self.default_network.as_deref())
            .context("no network selected: `nnm networks add <name> <url>`, or pass --network")?;
        let (name, net) = self
            .networks
            .get_key_value(name)
            .with_context(|| format!("no network named {name:?} (`nnm networks list`)"))?;
        Ok((name.as_str(), net))
    }
}

/// Write the key and read it back: a store that accepts a write it cannot return would
/// otherwise cost the operator the key once the file's copy is gone.
async fn write_keyring(store: &KeyStore, account: &str, multibase: &str) -> anyhow::Result<()> {
    let entry = store.entry(account)?;
    entry
        .set(multibase.as_bytes())
        .await
        .map_err(|e| anyhow::anyhow!("write the admin key to the keyring: {e}"))?;
    let back = entry
        .get()
        .await
        .map_err(|e| anyhow::anyhow!("read back the admin key from the keyring: {e}"))?;
    if back.as_deref() != Some(multibase.as_bytes()) {
        anyhow::bail!("the keyring did not return the admin key it was given");
    }
    Ok(())
}

/// Overwrite a replaced key's entry. `vti-secrets`' keyring store has no delete, so the
/// entry is emptied, which removes the key material.
async fn clear_keyring(store: &KeyStore, account: &str) {
    let result = match store.entry(account) {
        Ok(entry) => entry.set(&[]).await.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = result {
        eprintln!(
            "warning: could not clear the replaced admin key's keyring entry (service \
             {KEYRING_SERVICE}, account {account}): {e}. Remove it by hand."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use vti_common::error::AppError;

    /// An in-memory keyring: one map shared by every entry, as the OS store is.
    #[derive(Clone, Default)]
    struct MemKeyring(Arc<Mutex<HashMap<String, Vec<u8>>>>);

    struct MemEntry {
        ring: MemKeyring,
        account: String,
        fail_writes: bool,
    }

    type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T, AppError>> + Send + 'a>>;

    impl SeedStore for MemEntry {
        fn get(&self) -> Fut<'_, Option<Vec<u8>>> {
            let v = self.ring.0.lock().unwrap().get(&self.account).cloned();
            Box::pin(async move { Ok(v) })
        }
        fn set(&self, secret: &[u8]) -> Fut<'_, ()> {
            if self.fail_writes {
                return Box::pin(async { Err(AppError::SecretStore("locked".into())) });
            }
            self.ring
                .0
                .lock()
                .unwrap()
                .insert(self.account.clone(), secret.to_vec());
            Box::pin(async { Ok(()) })
        }
    }

    fn store(ring: &MemKeyring, plaintext: bool, fail_writes: bool) -> KeyStore {
        let ring = ring.clone();
        KeyStore::with_entries(
            Some(Arc::new(move |account: &str| {
                Box::new(MemEntry {
                    ring: ring.clone(),
                    account: account.to_string(),
                    fail_writes,
                }) as Box<dyn SeedStore>
            })),
            plaintext,
        )
    }

    fn legacy_profile(dir: &Path) -> (PathBuf, NewAdminKey) {
        let key = NewAdminKey::generate().unwrap();
        let path = dir.join("profile.json");
        // The shape an older `nnm` wrote.
        let legacy = serde_json::json!({
            "admin": {
                "did": key.did,
                "keyId": key.key_id,
                "privateKeyMultibase": key.private_key_multibase,
            },
            "networks": {},
        });
        std::fs::write(&path, legacy.to_string()).unwrap();
        (path, key)
    }

    #[tokio::test]
    async fn a_new_key_goes_to_the_keyring_and_never_to_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nnm").join("profile.json");
        let ring = MemKeyring::default();
        let ks = store(&ring, false, false);
        let key = NewAdminKey::generate().unwrap();
        let secret = key.private_key_multibase.clone();
        let did = key.did.clone();

        let mut profile = Profile::default();
        profile.set_admin(key, &ks, &path).await.unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&secret),
            "the private key must not be in the file"
        );
        assert!(!text.contains("privateKeyMultibase"));
        let loaded = Profile::load(&path).unwrap();
        let identity = loaded.admin_identity(&ks, &path).await.unwrap();
        assert_eq!(identity.did(), did);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
    }

    #[tokio::test]
    async fn a_legacy_plaintext_key_is_migrated_then_removed_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = legacy_profile(dir.path());
        let ring = MemKeyring::default();
        let ks = store(&ring, false, false);

        let mut profile = Profile::load(&path).unwrap();
        assert!(profile.migrate_plaintext_key(&ks, &path).await.unwrap());

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&key.private_key_multibase));
        assert_eq!(
            ring.0.lock().unwrap().get(&key.key_id).map(Vec::as_slice),
            Some(key.private_key_multibase.as_bytes())
        );
        let reloaded = Profile::load(&path).unwrap();
        assert_eq!(
            reloaded.admin_identity(&ks, &path).await.unwrap().did(),
            key.did
        );
        // A second run has nothing to move.
        let mut again = reloaded;
        assert!(!again.migrate_plaintext_key(&ks, &path).await.unwrap());
    }

    #[tokio::test]
    async fn a_failed_migration_keeps_the_file_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = legacy_profile(dir.path());
        let ring = MemKeyring::default();
        let mut profile = Profile::load(&path).unwrap();

        let err = profile
            .migrate_plaintext_key(&store(&ring, false, true), &path)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("could not be moved"), "{err:#}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(&key.private_key_multibase),
            "the key must not be lost"
        );

        // No credential store at all: the error names the opt-in.
        let err = profile
            .migrate_plaintext_key(&KeyStore::with_entries(None, false), &path)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("--plaintext-admin-key"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn plaintext_needs_the_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = legacy_profile(dir.path());
        let ring = MemKeyring::default();
        let profile = Profile::load(&path).unwrap();

        // On the opt-in the key stays where it is and is used.
        let opted_in = store(&ring, true, false);
        let mut kept = profile.clone();
        assert!(!kept.migrate_plaintext_key(&opted_in, &path).await.unwrap());
        assert_eq!(
            kept.admin_identity(&opted_in, &path).await.unwrap().did(),
            key.did
        );
        assert!(ring.0.lock().unwrap().is_empty());

        // Without it, an unmigrated plaintext key is refused.
        let err = profile
            .admin_identity(&store(&ring, false, false), &path)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("plaintext"), "{err}");
    }

    #[tokio::test]
    async fn the_opt_in_writes_plaintext_and_still_reads_the_keyring() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.json");
        let ring = MemKeyring::default();

        let mut profile = Profile::default();
        let key = NewAdminKey::generate().unwrap();
        let secret = key.private_key_multibase.clone();
        profile
            .set_admin(key, &store(&ring, true, false), &path)
            .await
            .unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains(&secret));
        assert!(ring.0.lock().unwrap().is_empty());

        // A key already in the keyring stays usable on the opt-in.
        let mut secure = Profile::default();
        let key = NewAdminKey::generate().unwrap();
        let did = key.did.clone();
        secure
            .set_admin(key, &store(&ring, false, false), &path)
            .await
            .unwrap();
        assert_eq!(
            secure
                .admin_identity(&store(&ring, true, false), &path)
                .await
                .unwrap()
                .did(),
            did
        );
    }

    #[tokio::test]
    async fn replacing_a_key_clears_the_old_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.json");
        let ring = MemKeyring::default();
        let ks = store(&ring, false, false);
        let mut profile = Profile::default();
        let first = NewAdminKey::generate().unwrap();
        let first_account = first.key_id.clone();
        profile.set_admin(first, &ks, &path).await.unwrap();
        profile
            .set_admin(NewAdminKey::generate().unwrap(), &ks, &path)
            .await
            .unwrap();
        assert_eq!(
            ring.0.lock().unwrap().get(&first_account).map(Vec::len),
            Some(0)
        );
    }

    #[tokio::test]
    async fn a_key_for_another_did_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.json");
        let ring = MemKeyring::default();
        let a = NewAdminKey::generate().unwrap();
        let b = NewAdminKey::generate().unwrap();
        let forged = NewAdminKey {
            did: a.did,
            key_id: a.key_id,
            private_key_multibase: b.private_key_multibase,
        };
        assert!(
            Profile::default()
                .set_admin(forged, &store(&ring, false, false), &path)
                .await
                .is_err()
        );
        assert!(ring.0.lock().unwrap().is_empty());
    }
}
