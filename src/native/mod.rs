//! Native (tokio + std::net + UDP) runtime layer. Gated behind feature = "native".

pub mod gateway;
pub mod platform;
pub mod probe;
pub mod resolver;

pub use gateway::{AsyncAmtGateway, AsyncAmtGatewayBuilder, DataEvent};
pub use platform::NativePlatform;

use std::net::{IpAddr, SocketAddr};

/// Whether `from` may be the relay in use, which answers from `discovery`,
/// where the Relay Discovery went, or from `named`, the address in its Relay
/// Advertisement. RFC 7450 has a gateway ignore a Membership Query
/// (§5.2.3.5.4) and Multicast Data (§5.2.3.3) from anywhere else.
///
/// `discovery` stays valid after the Advertisement because a load balancer on
/// the way can rewrite the relay's source to it. `0.0.0.0` and `::` never
/// match, though a kernel does deliver datagrams from them.
fn from_relay(from: SocketAddr, discovery: SocketAddr, named: Option<IpAddr>) -> bool {
    let ip = from.ip();
    from.port() == discovery.port()
        && !ip.is_unspecified()
        && (ip == discovery.ip() || Some(ip) == named)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relay_answers_from_the_discovery_or_the_named_address() {
        // The Discovery went to `anycast`; the Advertisement names `own`.
        let (anycast, own, other) = ("192.0.2.1:2268", "192.0.2.9:2268", "192.0.2.8:2268");
        let named = Some("192.0.2.9");
        for (from, discovery, named, want) in [
            (anycast, anycast, None, true),
            (own, anycast, named, true),
            // A load balancer rewrote the relay's source.
            (anycast, anycast, named, true),
            (own, anycast, None, false),
            (other, anycast, named, false),
            ("192.0.2.9:2269", anycast, named, false),
            // The scope of a link-local address is not compared.
            ("[fe80::1%2]:2268", "[fe80::1]:2268", None, true),
            // Not even from a relay that names no address.
            ("0.0.0.0:2268", anycast, Some("0.0.0.0"), false),
            ("[::]:2268", "[2001:db8::1]:2268", Some("::"), false),
        ] {
            let got = from_relay(
                from.parse().unwrap(),
                discovery.parse().unwrap(),
                named.map(|ip| ip.parse().unwrap()),
            );
            assert_eq!(got, want, "from {from}, named {named:?}");
        }
    }
}
