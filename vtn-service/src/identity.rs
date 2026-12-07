//! The network's identity, and resolving the identities of parties it deals with.
//!
//! **Provisioned:** a VTA mints the network's `did:webvh` from the `vtn-host` template (`vtn
//! setup`). Its keys are one [`DidSecretsBundle`], kept in the operator's `[secrets]` store
//! and never in `vtn.toml`. The VTA still custodies them; this is the service's working copy,
//! opened once from the sealed provisioning bundle. This follows the pattern of
//! `vti-voting-service` and `vti-witness`.
//!
//! **Development:** with no `[identity]`, a `did:key` from a seed under `data_dir`.
//!
//! Either way, keys held in cleartext on disk (`[secrets] backend = "plaintext"`, which also
//! needs `allow_plaintext = true`, or the development seed) are logged as a warning at every
//! boot, as the VTA and VTC do.

use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::sealed_transfer::DidKeyMaterialV2;
use vti_common::seed_store::SeedStore;
use vti_vtn::identity::Identity;

use crate::config::Config;

/// The network's identity, as configured.
pub async fn load(config: &Config) -> anyhow::Result<Identity> {
    match &config.identity {
        Some(provisioned) => {
            let secrets = config
                .secrets
                .as_ref()
                .context("[identity] needs a [secrets] store")?;
            let store = vti_secrets::create_seed_store(secrets, &config.data_dir)
                .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
            if let Some(warning) = cleartext_keys_warning(&provisioned.did, &*store) {
                tracing::warn!("{warning}");
            }
            let bundle = load_keys(&*store).await?.ok_or_else(|| {
                anyhow::anyhow!(
                    "{} has no keys in the configured secret store; run `vtn setup --from`",
                    provisioned.did
                )
            })?;
            if bundle.did != provisioned.did {
                anyhow::bail!(
                    "the secret store holds keys for {}, not the configured {}",
                    bundle.did,
                    provisioned.did
                );
            }
            from_bundle(&bundle)
        }
        None => {
            let identity = load_dev_seed(&config.seed_path())?;
            tracing::warn!("{}", dev_seed_warning(identity.did(), &config.seed_path()));
            Ok(identity)
        }
    }
}

/// The warning for a provisioned identity whose keys are in a store that holds them in
/// cleartext (`backend = "plaintext"`), or `None`.
pub fn cleartext_keys_warning(did: &str, store: &dyn SeedStore) -> Option<String> {
    store.holds_secret_in_cleartext().then(|| {
        format!(
            "SECURITY: the network identity {did}'s private keys are stored in PLAINTEXT \
             ([secrets] backend = \"plaintext\"). Anyone who can read the data directory, or a \
             backup of it, can sign as this network. Move them to a protected backend \
             (keyring, encrypted_file, aws, gcp, azure, vault or k8s) by provisioning again \
             with `vtn setup --from` into an empty store of that backend."
        )
    })
}

/// The warning for the development identity, whose seed is a cleartext file.
pub fn dev_seed_warning(did: &str, path: &Path) -> String {
    format!(
        "SECURITY: this network runs on a DEVELOPMENT identity ({did}) whose seed is a \
         PLAINTEXT file ({}). Anyone who can read it can sign as this network. Provision a \
         production identity with `vtn setup`.",
        path.display()
    )
}

/// The network's identity from its provisioned keys: the Ed25519 assertion key.
pub fn from_bundle(bundle: &DidSecretsBundle) -> anyhow::Result<Identity> {
    let signing = bundle
        .trust_task_signing_key()
        .ok_or_else(|| anyhow::anyhow!("{} has no Ed25519 signing key", bundle.did))?;
    Identity::from_private_key_multibase(
        &bundle.did,
        &signing.key_id,
        &signing.private_key_multibase,
    )
    .map_err(|e| anyhow::anyhow!("identity key: {e}"))
}

fn load_dev_seed(path: &Path) -> anyhow::Result<Identity> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "reading {} (run `vtn init` for a development identity, or `vtn setup` to \
             provision one from a VTA)",
            path.display()
        )
    })?;
    let bytes = crate::unhex(text.trim()).context("identity seed is not hex")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("identity seed must be 32 bytes"))?;
    Ok(Identity::from_ed25519_seed(&seed))
}

// ------------------------------------------------------------- key store

#[derive(Serialize, Deserialize)]
struct StoredKeys {
    version: u32,
    identity: DidSecretsBundle,
}

const KEYS_VERSION: u32 = 1;

/// The provisioned identity's keys; `None` when nothing is stored yet.
/// The provisioned identity's keys as messaging secrets (its Ed25519 key and its X25519
/// key-agreement key), for its mediator session. `None` without an `[identity]`.
pub async fn session_secrets(
    config: &Config,
) -> anyhow::Result<Option<Vec<affinidi_secrets_resolver::secrets::Secret>>> {
    let Some(provisioned) = &config.identity else {
        return Ok(None);
    };
    let secrets = config
        .secrets
        .as_ref()
        .context("[identity] needs a [secrets] store")?;
    let store = vti_secrets::create_seed_store(secrets, &config.data_dir)
        .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
    let bundle = load_keys(&*store)
        .await?
        .ok_or_else(|| anyhow::anyhow!("{} has no keys in the secret store", provisioned.did))?;
    let secrets = vta_sdk::did_key::secrets_from_bundle(&bundle)
        .map_err(|e| anyhow::anyhow!("identity keys: {e}"))?;
    Ok(Some(secrets))
}

pub async fn load_keys(store: &dyn SeedStore) -> anyhow::Result<Option<DidSecretsBundle>> {
    let Some(bytes) = store
        .get()
        .await
        .map_err(|e| anyhow::anyhow!("read the identity's keys from the secret store: {e}"))?
    else {
        return Ok(None);
    };
    let stored: StoredKeys = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow::anyhow!("the stored identity keys do not parse: {e}"))?;
    if stored.version != KEYS_VERSION {
        anyhow::bail!(
            "the stored identity keys are version {}, this binary reads version {KEYS_VERSION}",
            stored.version
        );
    }
    Ok(Some(stored.identity))
}

pub async fn save_keys(store: &dyn SeedStore, identity: &DidSecretsBundle) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(&StoredKeys {
        version: KEYS_VERSION,
        identity: identity.clone(),
    })?;
    store
        .set(&bytes)
        .await
        .map_err(|e| anyhow::anyhow!("write the identity's keys to the secret store: {e}"))
}

/// The working copy of the identity's keys from the sealed bundle's key material, each under
/// the verification-method id its DID document publishes.
pub fn bundle_from_material(material: &DidKeyMaterialV2) -> DidSecretsBundle {
    let entry = |key: &vta_sdk::sealed_transfer::SlotKeyPair| SecretEntry {
        key_id: key.key_id.clone(),
        key_type: key.key_type.clone(),
        private_key_multibase: key.private_key_multibase.clone(),
    };
    let mut secrets = vec![entry(&material.signing_key), entry(&material.ka_key)];
    secrets.extend(material.additional_signing_keys.iter().map(entry));
    DidSecretsBundle {
        did: material.did.clone(),
        secrets,
    }
}

// ---------------------------------------------------------------- resolver

/// Resolves parties' keys: `did:key` locally, `did:webvh` (what a VTA-provisioned VTC or VTN
/// is) over the network, accepting a key only if the DID document authorises it for the
/// proof's purpose (VTI-KEY-022). The resolver the VTC and the NNM verify with too.
pub use vti_vtn::resolve::VmKeyResolver as VtaKeyResolver;

#[cfg(test)]
mod cleartext_tests {
    use super::*;
    use vti_common::error::AppError;

    type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

    /// Any backend that does not report its secret as cleartext (keyring, KMS, ...).
    struct Protected;

    impl SeedStore for Protected {
        fn get(&self) -> BoxFuture<'_, Result<Option<Vec<u8>>, AppError>> {
            Box::pin(async { Ok(None) })
        }
        fn set(&self, _: &[u8]) -> BoxFuture<'_, Result<(), AppError>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// The boot warning follows the store, not the config: a cleartext store is named, a
    /// protected one is not.
    #[test]
    fn a_cleartext_store_is_warned_about_at_boot() {
        let dir = tempfile::tempdir().unwrap();
        let plaintext = vti_secrets::seed_store::PlaintextSeedStore::new(dir.path());
        let warning = cleartext_keys_warning("did:webvh:Qm:net.example", &plaintext)
            .expect("a plaintext store must be warned about");
        assert!(warning.contains("PLAINTEXT") && warning.contains("did:webvh:Qm:net.example"));

        assert!(cleartext_keys_warning("did:webvh:Qm:net.example", &Protected).is_none());
    }

    #[test]
    fn the_development_seed_is_warned_about() {
        let warning = dev_seed_warning("did:key:z6Mk", Path::new("/srv/vtn/seed"));
        assert!(warning.contains("DEVELOPMENT") && warning.contains("/srv/vtn/seed"));
    }
}
