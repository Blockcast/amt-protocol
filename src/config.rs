//! AMT Gateway Configuration
//!
//! AMT relay addresses and ports are **not** hardcoded - they are either:
//! 1. Discovered via DRIAD (RFC 8777) - DNS-based relay discovery
//! 2. Manually configured by the user

use crate::constants::DEFAULT_AMT_PORT;
use std::net::IpAddr;
use std::sync::Arc;

/// Caller-supplied policy on an advertised relay address (e.g. an allowlist).
/// The core owns only the structural checks (family, unicast); what addresses
/// a deployment trusts is the caller's.
#[derive(Clone)]
pub struct AddressPredicate(Arc<dyn Fn(IpAddr) -> bool + Send + Sync>);

impl AddressPredicate {
    pub fn new(f: impl Fn(IpAddr) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
    pub fn allows(&self, address: IpAddr) -> bool {
        (self.0)(address)
    }
}

impl std::fmt::Debug for AddressPredicate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressPredicate(..)")
    }
}

/// Where Request, Update and Teardown go once a Relay Advertisement arrives.
#[derive(Debug, Clone, Default)]
pub enum AdvertisedAddress {
    /// Use the advertised address as the relay, unchecked (native default).
    #[default]
    Adopt,
    /// Discovery optional (RFC 8777 D=1): the configured relay stays the target.
    Ignore,
    /// Discovery required (D=0): use the advertised address if it is a unicast
    /// address of the relay's family that the predicate admits; else the
    /// handshake fails with `DiscoveryFailed`.
    Validate(AddressPredicate),
}

/// AMT Gateway Configuration
#[derive(Debug, Clone)]
pub struct AmtConfig {
    /// AMT relay address. Always a real relay: discovery by source is done
    /// before construction (`AsyncAmtGateway::builder_for_source`, or the
    /// caller's own DRIAD lookup), never encoded here (AMT-02).
    pub relay_address: IpAddr,

    /// AMT relay port
    /// Default: 2268 (RFC 7450)
    pub relay_port: u16,

    /// Keep-alive interval in seconds
    /// Send periodic Membership Update to maintain tunnel state
    /// Default: 60 seconds, 0 to disable
    /// RFC 7450 Section 5.2.3.4: "The gateway MAY send periodic Membership Update messages"
    pub keepalive_interval_secs: u32,

    /// Send a Teardown on shutdown even when the relay's last Membership
    /// Query left the G flag unset (BLO-46706). Off by default, because such
    /// a relay does not support Teardown (RFC 7450 §5.1.4.5) and a compliant
    /// gateway sends none. On, the Teardown carries an all-zero Gateway
    /// Address (port 0, `::`), the shape non-compliant gateways in the field
    /// send. For relay-side billing tests only.
    pub force_teardown: bool,

    /// Transmissions per handshake exchange (Discovery, and Request before it
    /// restarts discovery): one send plus `n - 1` retransmissions. Default 4.
    pub handshake_transmissions: u32,

    /// Space handshake retransmissions per RFC 7450 §5.2.3.4.3 / §5.2.3.5.3
    /// (random in [1 s, min(1 s * 2^retries, 120 s)]) instead of the fixed
    /// 5 s, resending the same Discovery or Request (same nonce). An unanswered
    /// handshake Request is then retransmitted and fails with `QueryFailed`,
    /// instead of restarting discovery. Off by default.
    pub rfc7450_retransmit: bool,

    /// What to do with the address a Relay Advertisement carries.
    pub advertised_address: AdvertisedAddress,
}

impl AmtConfig {
    /// Default keep-alive interval (60 seconds)
    pub const DEFAULT_KEEPALIVE_SECS: u32 = 60;
    /// Default transmissions per handshake exchange (1 + 3 retries).
    pub const DEFAULT_HANDSHAKE_TRANSMISSIONS: u32 = 4;

    /// Create new AMT configuration with manual relay
    pub fn new(relay_address: IpAddr, relay_port: Option<u16>) -> Self {
        Self {
            relay_address,
            relay_port: relay_port.unwrap_or(DEFAULT_AMT_PORT),
            keepalive_interval_secs: Self::DEFAULT_KEEPALIVE_SECS,
            force_teardown: false,
            handshake_transmissions: Self::DEFAULT_HANDSHAKE_TRANSMISSIONS,
            rfc7450_retransmit: false,
            advertised_address: AdvertisedAddress::Adopt,
        }
    }

    /// Set keep-alive interval
    pub fn with_keepalive(mut self, interval_secs: u32) -> Self {
        self.keepalive_interval_secs = interval_secs;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manual_config() {
        let cfg = AmtConfig::new("192.0.2.1".parse().unwrap(), None);
        assert_eq!(cfg.relay_port, DEFAULT_AMT_PORT);
        let cfg = AmtConfig::new("192.0.2.1".parse().unwrap(), Some(3000));
        assert_eq!(cfg.relay_port, 3000);
    }
}
