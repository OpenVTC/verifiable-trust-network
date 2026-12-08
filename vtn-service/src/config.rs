//! Service configuration (`vtn.toml`).
//!
//! A provisioned network has an `[identity]` table and a `[secrets]` store, both written by
//! `vtn setup --from` once a VTA has minted the identity (VTI-VTN-001). Without `[identity]`
//! the service runs on a development `did:key` from a seed under `data_dir` (`vtn init`).

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vti_secrets::SecretsConfig;
use vti_vtn::groups::RoleDef;
use vti_vtn::model::{Framework, Visibility};
use vti_vtn::relay::DEFAULT_MAX_HOPS;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The reverse proxies in front of `listen` whose `X-Forwarded-For` the Trust Task door's
    /// per-address limit reads (`crate::rate_limit`), as the VTA's and VTC's
    /// `trust_xff_cidrs`. Empty by default: every request is charged to its TCP peer. The
    /// header is read only when the TCP peer is inside one of these ranges, walked from the
    /// right past every listed proxy. A range covering every address (`0.0.0.0/0`, `::/0`) is
    /// refused at load. Name only proxies that overwrite or append to the header, never a
    /// layer-4 forwarder.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "vti_common::rate_limit::deserialize_trusted_proxy_cidrs"
    )]
    pub trust_xff_cidrs: Vec<ipnetwork::IpNetwork>,
    /// Public base URL; status list URLs in issued credentials are built from it.
    pub base_url: String,
    /// Data directory for the store (and the development seed).
    pub data_dir: PathBuf,
    /// DIDs allowed to administer the network: the operators' NNM identities.
    #[serde(default)]
    pub admins: Vec<String>,
    /// How long a fetched status list (of a community or member network) is trusted before
    /// refetching. A revocation elsewhere can take this long to be seen here.
    #[serde(default = "default_status_cache")]
    pub status_cache_seconds: i64,
    /// A DID resolver sidecar. Unset: resolve directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_url: Option<String>,
    /// PEM files of certificate authorities to trust, beside the system's, when this
    /// network calls another party over HTTPS: a private CA in a closed deployment.
    /// Endpoints are always `https://` (`vtn/groups/register`).
    ///
    /// Status lists are fetched with vta-sdk's hardened client, because their URLs come
    /// from credentials. That client trusts these roots only when private endpoints are
    /// allowed (`VTA_ALLOW_PRIVATE_ENDPOINTS=1`), which a closed deployment already needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_root_certificates: Vec<PathBuf>,
    pub network: NetworkConfig,
    #[serde(default)]
    pub membership: MembershipConfig,
    #[serde(default)]
    pub directory: DirectoryConfig,
    /// The roles members register groups for, e.g. `admins`, `notifications`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleDef>,
    #[serde(default)]
    pub relay: RelayConfig,
    /// Browser sign-in (`auth/oob/*`, A13).
    #[serde(default)]
    pub auth: AuthConfig,
    /// Rooms the network opens for a role (design §5.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rooms: Vec<crate::rooms::RoomDef>,
    /// The VTA-provisioned identity. Absent: development `did:key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ProvisionedIdentity>,
    /// Where the provisioned identity's keys are kept. Required with `[identity]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretsConfig>,
    /// The trust registry this network's membership is projected to (A23,
    /// `docs/trust-registry.md`). Absent: no projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryConfig>,
    /// The network's own mediator session (DIDComm), for what it sends: its trust-registry
    /// records (`docs/trust-registry.md`). Absent: the network sends nothing over DIDComm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messaging: Option<MessagingConfig>,
    /// How many requests `POST /v1/trust-tasks` takes (`crate::routes`).
    #[serde(default, skip_serializing_if = "RateLimitsConfig::is_default")]
    pub rate_limits: RateLimitsConfig,
}

/// The Trust Task door's rate limits (`POST /v1/trust-tasks`): one per client address, then one
/// across every client. Each value is at least 1, so neither limit can be turned off by
/// configuration.
///
/// The client is the TCP peer, unless that peer is a proxy named in
/// [`Config::trust_xff_cidrs`], when it is the client the proxy's `X-Forwarded-For` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitsConfig {
    /// Requests one address may send back to back.
    #[serde(default = "default_address_burst")]
    pub address_burst: NonZeroU32,
    /// Then one request per this many milliseconds.
    #[serde(default = "default_address_interval_ms")]
    pub address_interval_ms: NonZeroU64,
    /// Requests a second across every client, sustained: a backstop against a flood.
    #[serde(default = "default_total_per_sec")]
    pub total_per_sec: NonZeroU32,
    /// Requests across every client admitted at once after a quiet spell.
    #[serde(default = "default_total_burst")]
    pub total_burst: NonZeroU32,
}

/// The per-address burst unless configured: the VTC's per-address ceiling on its own Trust Task
/// door before anything is verified (a burst of 120, then one every 250 ms).
pub const DEFAULT_ADDRESS_BURST: NonZeroU32 = NonZeroU32::new(120).expect("non-zero");
/// The per-address interval unless configured, in milliseconds.
pub const DEFAULT_ADDRESS_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(250).expect("non-zero");

fn default_address_burst() -> NonZeroU32 {
    DEFAULT_ADDRESS_BURST
}

fn default_address_interval_ms() -> NonZeroU64 {
    DEFAULT_ADDRESS_INTERVAL_MS
}

fn default_total_per_sec() -> NonZeroU32 {
    vti_trust_task_server::http::RequestLimit::DEFAULT.per_sec
}

fn default_total_burst() -> NonZeroU32 {
    vti_trust_task_server::http::RequestLimit::DEFAULT.burst
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        Self {
            address_burst: DEFAULT_ADDRESS_BURST,
            address_interval_ms: DEFAULT_ADDRESS_INTERVAL_MS,
            total_per_sec: default_total_per_sec(),
            total_burst: default_total_burst(),
        }
    }
}

impl RateLimitsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The network's DIDComm session through its mediator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MessagingConfig {
    /// The mediator the network's DID document routes DIDComm through: the `uri` of its
    /// `DIDCommMessaging` service. The mediator must accept this network's DID.
    pub mediator_did: String,
    /// How long to wait for an answer to a request, in seconds.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
}

fn default_request_timeout() -> u64 {
    20
}

/// `[registry]`: where this network's membership is published as TRQP records, so a
/// verifier can ask "is X a member of this network?" of the registry it already trusts,
/// without asking the network (design §7, A23).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    /// The registry's DID: the registry authoritative for this network. The network's DID
    /// document names it (`TrustRegistry` referral) and every record names this network as
    /// its authority.
    pub did: String,
    /// The `https://` base of the registry's public query surface (TRQP REST
    /// `/authorization`, the Trust Task HTTPS binding `/trust-tasks`), advertised in the
    /// network profile so a verifier and the landing page can query it directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_url: Option<String>,
    /// What is published: `members` (acknowledged entries only, the default: a listing
    /// is not membership, VTI-VTN-013) or `members-and-listed` (also listed parties, under
    /// their own action).
    #[serde(default)]
    pub publish: crate::registry::Publish,
    /// How often the whole projection is reconciled against the registry, in seconds. A
    /// lifecycle change is projected at once; the reconcile catches anything missed.
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,
}

fn default_sync_interval() -> u64 {
    3600
}

/// Browser sign-in: a wallet approves the landing page's key (`auth/oob/*`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// How long a browser key the wallet approved may sign as its approver, in hours: at
    /// most 24 (A20). The grant's own end is the other bound; the earlier one applies.
    #[serde(default = "default_browser_key_hours")]
    pub browser_key_hours: u64,
    /// The host of the trigger link the landing page shows a wallet (VTI-LNK-060): a
    /// universal-link domain, never this network's own (VTI-LNK-084).
    #[serde(default = "default_link_host")]
    pub link_host: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            browser_key_hours: default_browser_key_hours(),
            link_host: default_link_host(),
        }
    }
}

fn default_link_host() -> String {
    vti_oob_server::DEFAULT_LINK_HOST.to_string()
}

fn default_browser_key_hours() -> u64 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionedIdentity {
    /// The network's `did:webvh`, minted by the VTA.
    pub did: String,
    /// The VTA that minted it and custodies its keys.
    pub vta_did: String,
    /// The VTA context it lives in.
    pub context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Identified owner (VTI-VTN-002): a DID or a legal name.
    pub owner: String,
    pub framework: Framework,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipConfig {
    /// Validity of a membership grant, in days. Re-acknowledgement is needed after it
    /// (DTG Core's interim lifecycle control).
    #[serde(default = "default_grant_days")]
    pub grant_validity_days: i64,
}

impl Default for MembershipConfig {
    fn default() -> Self {
        Self {
            grant_validity_days: default_grant_days(),
        }
    }
}

/// Accepting broadcasts from networks this one is a member of, and passing them on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// Relay broadcasts from parent networks into this network's groups. Off: deliveries
    /// to this network's network groups are refused.
    #[serde(default = "default_true")]
    pub accept: bool,
    /// Refuse an envelope that has already been through more hops than this.
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
    /// Lifetime of a broadcast this network originates, in hours: at most 168 (7 days, A20).
    #[serde(default = "default_ttl_hours")]
    pub ttl_hours: i64,
    /// Delivery attempts per group before giving up (the first included).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// First retry delay in seconds; doubles each attempt, capped at an hour.
    #[serde(default = "default_retry_base")]
    pub retry_base_seconds: i64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            accept: true,
            max_hops: DEFAULT_MAX_HOPS,
            ttl_hours: default_ttl_hours(),
            max_attempts: default_max_attempts(),
            retry_base_seconds: default_retry_base(),
        }
    }
}

fn default_max_hops() -> usize {
    DEFAULT_MAX_HOPS
}

fn default_ttl_hours() -> i64 {
    24
}

fn default_max_attempts() -> u32 {
    8
}

fn default_retry_base() -> i64 {
    30
}

/// Who can see the member directory (and the index and graph, which publish the same set).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    /// `public` (anyone), `members` (members of this network and admins), or `admins`.
    #[serde(default)]
    pub visibility: Visibility,
    /// Show member counts on the landing page even when the directory is restricted.
    #[serde(default = "default_true")]
    pub show_counts: bool,
    /// How many levels of member networks a federated search follows. 0 disables it.
    #[serde(default = "default_federate_depth")]
    pub federate_depth: usize,
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            visibility: Visibility::default(),
            show_counts: true,
            federate_depth: default_federate_depth(),
        }
    }
}

fn default_federate_depth() -> usize {
    3
}

fn default_true() -> bool {
    true
}

fn default_status_cache() -> i64 {
    300
}

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8400";

fn default_listen() -> String {
    DEFAULT_LISTEN.into()
}

fn default_grant_days() -> i64 {
    365
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let config: Self =
            toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let mut errors = Vec::new();
        for admin in &self.admins {
            if !admin.starts_with("did:") {
                errors.push(format!("admins: {admin:?} is not a DID"));
            }
        }
        if self.identity.is_some() && self.secrets.is_none() {
            errors.push("[identity] needs a [secrets] store holding its keys".into());
        }
        let mut seen = std::collections::HashSet::new();
        for role in &self.roles {
            if !vti_vtn::groups::valid_role_name(&role.name) {
                errors.push(format!(
                    "roles: {:?} must be lowercase letters, digits, '-' or '_'",
                    role.name
                ));
            }
            if !seen.insert(&role.name) {
                errors.push(format!("roles: {:?} is defined twice", role.name));
            }
        }
        let portal_host = self
            .base_url
            .split("://")
            .nth(1)
            .map(|rest| rest.split(['/', ':']).next().unwrap_or(rest));
        if let Err(e) = vti_oob_server::check_link_host(&self.auth.link_host, portal_host) {
            errors.push(format!("auth: link_host: {e}"));
        }
        if !(1..=24).contains(&self.auth.browser_key_hours) {
            errors.push(format!(
                "auth: browser_key_hours must be 1..=24 (A20), not {}",
                self.auth.browser_key_hours
            ));
        }
        if let Some(registry) = &self.registry {
            if !registry.did.starts_with("did:") {
                errors.push(format!("registry: did {:?} is not a DID", registry.did));
            }
            if let Some(url) = &registry.query_url
                && crate::registry::origin_of(url).is_none()
            {
                errors.push(format!(
                    "registry: query_url {url:?} must be an https:// URL (the registry's public \
                     query base, e.g. https://registry.example.org)"
                ));
            }
            if registry.sync_interval_secs < 60 {
                errors.push(format!(
                    "registry: sync_interval_secs must be at least 60, not {}",
                    registry.sync_interval_secs
                ));
            }
        }
        if let Some(messaging) = &self.messaging {
            if !messaging.mediator_did.starts_with("did:") {
                errors.push(format!(
                    "messaging: mediator_did {:?} is not a DID",
                    messaging.mediator_did
                ));
            }
            if self.identity.is_none() {
                errors.push(
                    "messaging: needs a provisioned [identity]: the session uses its key-agreement \
                     key, which a development did:key does not have"
                        .into(),
                );
            }
            if !(1..=300).contains(&messaging.request_timeout_secs) {
                errors.push(format!(
                    "messaging: request_timeout_secs must be 1..=300, not {}",
                    messaging.request_timeout_secs
                ));
            }
        }
        if !(1..=24 * 7).contains(&self.relay.ttl_hours) {
            errors.push(format!(
                "relay: ttl_hours must be 1..=168 (a broadcast lasts at most 7 days), not {}",
                self.relay.ttl_hours
            ));
        }
        for room in &self.rooms {
            if !valid_room_id(&room.id) {
                errors.push(format!(
                    "rooms: id {:?} must start with a lowercase letter or digit, then up to 62 \
                     lowercase letters, digits or '-'",
                    room.id
                ));
            }
            if !self.roles.iter().any(|r| r.name == room.role) {
                errors.push(format!(
                    "rooms: {:?} is for role {:?}, which is not defined",
                    room.id, room.role
                ));
            }
            if room.pass_minutes <= 0 || room.pass_minutes > 24 * 60 {
                errors.push(format!(
                    "rooms: {:?} pass_minutes must be 1..=1440",
                    room.id
                ));
            }
        }
        if self.base_url.ends_with('/') {
            errors.push("base_url must not end with '/'".into());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            anyhow::bail!("configuration errors:\n  - {}", errors.join("\n  - "))
        }
    }

    pub fn to_toml_string(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn seed_path(&self) -> PathBuf {
        self.data_dir.join("identity.seed")
    }

    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }
}

/// A room id as `vtn/_shared/0.1` `RoomDef.id` has it: `^[a-z0-9][a-z0-9-]{0,62}$`.
fn valid_room_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id.len() <= 63
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}
