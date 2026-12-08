//! Rate limits on the Trust Task door, `POST /v1/trust-tasks` (`[rate_limits]`,
//! [`RateLimitsConfig`]).
//!
//! Two limits, refused before the body is read and in this order:
//!
//! 1. **per client address**: by default a burst of 120, then one every 250 ms — the VTC's
//!    per-address ceiling on its own Trust Task door before anything is verified. Refused `429`
//!    with `Retry-After`, in the workspace's rate-limit shape (`x-rate-limit-source: vtn`, a
//!    JSON body naming the `address` limiter). Charged first, so one client spending its own
//!    budget does not spend the door's.
//! 2. **the whole door**: [`vti_trust_task_server::http::RequestLimiter`], 200 a second, bursts
//!    of 400 by default — the backstop `vti_trust_task_server::http::routes` puts in front of
//!    every service that mounts it, which this network does not (it serves its own handler for
//!    the browser sign-in's connection context). Refused as the framework's retryable
//!    `unavailable`, with `Retry-After`.
//!
//! The client address is the TCP peer's, an IPv6 client charged as its `/64` — unless the peer
//! is a reverse proxy named in `trust_xff_cidrs`, when it is the client that proxy's
//! `X-Forwarded-For` names ([`TrustedProxyKeyExtractor`], the rule the VTA and VTC key by).
//! `X-Forwarded-For` from any other peer is ignored, and an unreadable chain from a named proxy
//! is refused `400`. Behind a reverse proxy that is not named, every client is charged to the
//! proxy's address, as the sign-in's own per-address limits are.
//!
//! A request with no peer address cannot be charged to anyone and is refused `403`, so the
//! router must be served with `into_make_service_with_connect_info`. The `GET` routes are not
//! limited here.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use vti_common::rate_limit::{LimiterSweep, TrustedProxyKeyExtractor};
use vti_trust_task_server::http::{RequestLimit, RequestLimiter};

use crate::config::RateLimitsConfig;

/// `x-rate-limit-source` on the network's own `429`s.
pub const RATE_LIMIT_SOURCE: &str = "vtn";

/// The name of the per-address limiter, in a `429`'s body.
pub const ADDRESS_LIMITER: &str = "address";

/// The door's limiters, shared by every request.
#[derive(Clone)]
pub struct DoorLimiters {
    address: KeyedRateLimiterState<IpAddr>,
    total: Arc<RequestLimiter>,
    clients: TrustedProxyKeyExtractor,
    /// Sweeps idle buckets out of `address` while the router lives.
    _sweep: LimiterSweep,
}

impl DoorLimiters {
    pub fn new(limits: &RateLimitsConfig, clients: TrustedProxyKeyExtractor) -> Self {
        let sweep = LimiterSweep::new();
        let address = KeyedRateLimiterState::per_period(
            Duration::from_millis(limits.address_interval_ms.get()),
            limits.address_burst.get(),
        )
        .with_source(RATE_LIMIT_SOURCE)
        .with_limiter_name(ADDRESS_LIMITER);
        Self {
            address: sweep.swept(address),
            total: Arc::new(RequestLimiter::new(RequestLimit {
                per_sec: limits.total_per_sec,
                burst: limits.total_burst,
            })),
            clients,
            _sweep: sweep,
        }
    }
}

/// The middleware in front of `POST /v1/trust-tasks`.
pub async fn limit(State(limits): State<DoorLimiters>, request: Request, next: Next) -> Response {
    let client = match limits.clients.client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return limits.address.refuse(&refusal),
    };
    if let Err(refusal) = limits.address.check(client.key) {
        if limits.address.first_refusal_in_window(&client.key) {
            tracing::warn!(
                client = %client.key,
                "address over the Trust Task door's rate limit; refusing it until its bucket refills"
            );
        }
        return limits.address.refuse(&refusal);
    }
    if let Err(retry_after) = limits.total.check() {
        tracing::debug!("Trust Task door over its total rate limit");
        return RequestLimiter::refusal(retry_after);
    }
    next.run(request).await
}
