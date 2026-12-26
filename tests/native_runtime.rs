//! Tier 2 integration tests for the native AsyncAmtGateway runtime.

#![cfg(feature = "native")]

mod common;

use amt_protocol::messages::{AmtMessage, MessageType};
use amt_protocol::native::AsyncAmtGateway;
use common::fake_relay::{synth_v4_udp, synth_v6_udp, FakeRelay};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::test(flavor = "current_thread")]
async fn oneshot_happy_path_v4() {
    let relay = FakeRelay::bind("v4").await;
    let inner = synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"hello");
    relay.spawn(inner.clone());

    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .keepalive(Duration::from_secs(60))
        .build()
        .await
        .expect("build gateway");

    let mut data_rx = gw.subscribe_data();

    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .expect("subscribe");

    let evt = tokio::time::timeout(Duration::from_secs(5), data_rx.recv())
        .await
        .expect("timed out waiting for DataEvent")
        .expect("broadcast closed");

    assert_eq!(evt.src, "10.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(evt.group, "232.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert_eq!(evt.src_port, 5004);
    assert_eq!(evt.dst_port, 5005);
    assert_eq!(&evt.payload[..], b"hello");

    gw.shutdown().await.expect("shutdown");
    await_authenticated_teardown(&relay).await;

    let captured = relay.captured.lock().await;
    assert!(captured.message_types.contains(&1));
    assert!(captured.message_types.contains(&3));
    assert!(captured.message_types.contains(&5));
    assert!(captured.message_types.contains(&7));
    assert_eq!(captured.authenticated_teardowns.len(), 1);
}

/// The relay parsed and authenticated a Teardown (RFC 7450 §5.3.3.5): a
/// datagram that merely starts with the Teardown type byte does not count.
async fn await_authenticated_teardown(relay: &FakeRelay) {
    tokio::time::timeout(
        Duration::from_secs(5),
        relay.teardown_authenticated.notified(),
    )
    .await
    .expect("the relay never authenticated a Teardown");
}

#[tokio::test(flavor = "current_thread")]
async fn oneshot_happy_path_v6() {
    let relay = FakeRelay::bind("v6").await;
    // v6 inner that matches the v6 (S,G) we subscribe to below.
    // src = 2001:db8::1 octets, dst = ff3e::1234 octets.
    let src: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    ];
    let dst: [u8; 16] = [0xff, 0x3e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34];
    let inner = synth_v6_udp(src, dst, 5004, 5005, b"hello");
    relay.spawn(inner);

    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .build()
        .await
        .expect("build gateway");

    let mut data_rx = gw.subscribe_data();
    gw.subscribe(
        "ff3e::1234".parse().unwrap(),
        Some("2001:db8::1".parse().unwrap()),
    )
    .await
    .expect("subscribe v6");

    let evt = tokio::time::timeout(Duration::from_secs(5), data_rx.recv())
        .await
        .expect("timed out")
        .expect("broadcast closed");
    assert_eq!(&evt.payload[..], b"hello");

    gw.shutdown().await.expect("shutdown");
    // An IPv6 Gateway IP Address travels verbatim (RFC 7450 §5.1.7.7).
    await_authenticated_teardown(&relay).await;
}

#[tokio::test(flavor = "current_thread")]
async fn subscribe_data_multi_consumer() {
    let relay = FakeRelay::bind("v4").await;
    let inner = synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"x");
    relay.spawn(inner);

    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .build()
        .await
        .unwrap();
    let mut rx_a = gw.subscribe_data();
    let mut rx_b = gw.subscribe_data();

    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let a = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .unwrap()
        .unwrap();
    let b = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&a.payload[..], b"x");
    assert_eq!(&b.payload[..], b"x");

    gw.shutdown().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn subscribe_v4_relay_rejects_v6_group() {
    let relay = FakeRelay::bind("v4").await;
    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .build()
        .await
        .unwrap();

    let err = gw
        .subscribe(
            "ff3e::1234".parse().unwrap(),
            Some("2001:db8::1".parse().unwrap()),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("family"), "got: {err}");

    gw.shutdown().await.unwrap();
}

/// A fatal socket error must make the gateway report itself DEAD.
///
/// Regression guard for the `--tunnels` liveness verdict (BLO-33457). The
/// runtime published whatever state the SubscriptionManager last reported, and
/// the manager cannot observe socket failures — so a gateway whose task had
/// already died on a send error still read `Active`. That is precisely the
/// shape `amt-verify` counts as a surviving tunnel, so a host-side send failure
/// during a ramp would have inflated the measured ceiling instead of showing up
/// as an instrument failure.
///
/// The relay advertises 255.255.255.255, so the gateway redirects there and its
/// next `send_to` fails EACCES on a socket without SO_BROADCAST. This is the
/// only way to drive the fatal-socket path from outside the process: the
/// destination is fixed for the session, so a send failure reachable *after* a
/// completed handshake cannot be forced without a production fault-injection
/// seam.
#[tokio::test(flavor = "current_thread")]
async fn fatal_send_error_reports_dead_not_active() {
    let relay = FakeRelay::bind("v4").await;
    relay.spawn_advertising(
        synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"x"),
        Some("255.255.255.255".parse().unwrap()),
    );

    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .keepalive(Duration::from_secs(1))
        .build()
        .await
        .expect("build gateway");

    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .expect("subscribe");

    // Let discovery -> advertisement -> redirected (failing) send play out.
    tokio::time::sleep(Duration::from_secs(2)).await;

    assert!(
        gw.has_fatal().await,
        "a failed send_to must be recorded as a fatal runtime error"
    );
    // Closed specifically, not merely "not Active": the contract is that a
    // gateway whose runtime task has exited reports Closed on EVERY exit path.
    // Before this was published explicitly the runtime left whatever state the
    // manager last reported (here `Idle`/`Requesting`, but `Active` when the
    // failure lands after a completed handshake), which is what let a caller
    // count a dead tunnel as live state.
    assert_eq!(
        gw.state(),
        amt_protocol::GatewayState::Closed,
        "a gateway whose runtime died on a socket error must report Closed"
    );
    assert_eq!(
        gw.keepalives_sent(),
        0,
        "a keep-alive that never left the process must not be counted as one"
    );
}

/// A one-shot DRIAD nameserver: answers the first query it gets with one
/// IPv4 AMTRELAY record per `(precedence, relay)`, echoing the query's header
/// and question (not its OPT record).
async fn spawn_driad_dns(records: Vec<(u8, [u8; 4])>) -> std::net::SocketAddr {
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, src) = dns.recv_from(&mut buf).await.unwrap();
        let query = &buf[..n];
        let mut end = 12;
        while query[end] != 0 {
            end += 1 + query[end] as usize;
        }
        let mut resp = query[..end + 5].to_vec();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1
        resp[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        resp[8..12].fill(0);
        for (precedence, relay) in records {
            resp.extend_from_slice(&[0xC0, 0x0C, 0x01, 0x04, 0x00, 0x01]);
            resp.extend_from_slice(&300u32.to_be_bytes());
            resp.extend_from_slice(&6u16.to_be_bytes());
            resp.extend_from_slice(&[precedence, 0x01]);
            resp.extend_from_slice(&relay);
        }
        dns.send_to(&resp, src).await.unwrap();
    });
    dns_addr
}

/// A reply listing more relays than a gateway will ever try is cut to the most
/// preferred few, so a large RRset cannot turn into an unbounded walk.
#[tokio::test(flavor = "current_thread")]
async fn driad_resolution_keeps_only_the_most_preferred_candidates() {
    use amt_protocol::driad::DriadRelayAddress;
    use amt_protocol::native::resolver::{resolve_candidates_via, MAX_CANDIDATES};

    let offered: Vec<(u8, [u8; 4])> = (1..=10).rev().map(|i| (i * 10, [127, 0, 0, i])).collect();
    let dns_addr = spawn_driad_dns(offered).await;

    let candidates = resolve_candidates_via("10.0.0.1".parse().unwrap(), &[dns_addr])
        .await
        .expect("resolve");
    let kept: Vec<_> = candidates
        .iter()
        .map(|c| (c.precedence, c.relay.clone()))
        .collect();
    let expected: Vec<_> = (1..=MAX_CANDIDATES as u8)
        .map(|i| {
            let relay = DriadRelayAddress::Ip([127, 0, 0, i].into());
            (i * 10, relay)
        })
        .collect();
    assert_eq!(kept, expected);
}

/// A relay that never answers holds the walk for its whole handshake budget;
/// `discovery_timeout` bounds the build instead.
#[tokio::test(flavor = "current_thread")]
async fn driad_build_honours_the_discovery_timeout() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = spawn_driad_dns(vec![(10, [127, 0, 0, 1])]).await;

    let started = std::time::Instant::now();
    let err = AsyncAmtGateway::builder_for_source("10.0.0.1".parse().unwrap())
        .relay_port(silent.local_addr().unwrap().port())
        .nameservers(vec![dns_addr])
        .discovery_timeout(Duration::from_millis(300))
        .build()
        .await
        .err()
        .expect("a silent relay cannot complete the handshake");
    assert!(err.to_string().contains("within"), "{err:#}");
    // One discovery attempt alone waits DISCOVERY_TIMEOUT_MS.
    assert!(
        started.elapsed() < Duration::from_millis(amt_protocol::subscription::DISCOVERY_TIMEOUT_MS)
    );
}

/// Subscribe on a DRIAD-built gateway and require the relay's data to arrive.
async fn assert_data_flows(gw: AsyncAmtGateway) {
    let mut data_rx = gw.subscribe_data();
    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .expect("subscribe");
    let evt = tokio::time::timeout(Duration::from_secs(5), data_rx.recv())
        .await
        .expect("timed out waiting for DataEvent")
        .expect("broadcast closed");
    assert_eq!(&evt.payload[..], b"hello");
    gw.shutdown().await.expect("shutdown");
}

/// DRIAD offers two relays. The preferred one cannot complete the handshake
/// (a broadcast address, so its first send fails on a socket without
/// SO_BROADCAST); the build walks on to the working one and reports it, and
/// that tunnel carries data.
#[tokio::test(flavor = "current_thread")]
async fn driad_build_walks_past_a_relay_that_fails_the_handshake() {
    let relay = FakeRelay::bind("v4").await;
    relay.spawn(synth_v4_udp(
        [10, 0, 0, 1],
        [232, 0, 0, 1],
        5004,
        5005,
        b"hello",
    ));
    let dns_addr = spawn_driad_dns(vec![(10, [255, 255, 255, 255]), (20, [127, 0, 0, 1])]).await;

    let gw = AsyncAmtGateway::builder_for_source("10.0.0.1".parse().unwrap())
        .relay_port(relay.addr.port())
        .keepalive(Duration::from_secs(60))
        .nameservers(vec![dns_addr])
        .build()
        .await
        .expect("the build walks to the working relay");
    assert_eq!(gw.relay(), relay.addr.ip());
    assert_data_flows(gw).await;
}

/// The relay keys its tunnel by the gateway's address and answers every
/// Request at the port of the first one, as upstream Linux AMT does. The
/// build's handshake check sends that first Request, so the gateway has to
/// keep the check's socket: a Request from any other port has its Membership
/// Query sent to the first port, and the tunnel never comes up.
#[tokio::test(flavor = "current_thread")]
async fn driad_build_keeps_the_checked_socket_for_an_address_keyed_relay() {
    let relay = FakeRelay::bind("v4").await;
    relay.spawn_keyed_by_gateway_address(synth_v4_udp(
        [10, 0, 0, 1],
        [232, 0, 0, 1],
        5004,
        5005,
        b"hello",
    ));
    let dns_addr = spawn_driad_dns(vec![(10, [127, 0, 0, 1])]).await;

    let gw = AsyncAmtGateway::builder_for_source("10.0.0.1".parse().unwrap())
        .relay_port(relay.addr.port())
        .keepalive(Duration::from_secs(60))
        .nameservers(vec![dns_addr])
        .build()
        .await
        .expect("the relay accepts the handshake");
    assert_eq!(gw.relay(), relay.addr.ip());
    assert_data_flows(gw).await;
}

/// A relay that rotates its MAC secret (RFC 7450 §5.3.6) refuses an Update
/// carrying a MAC it no longer retains. Here a MAC lives 0.6-0.8 s, under one
/// 1 s keep-alive period, so a gateway refreshing with bare Updates (reusing
/// the handshake's MAC) gets data once and never again. Re-Requesting on the
/// query timer gets a fresh MAC each cycle, so every cycle's Update is
/// accepted and draws data, on the one tunnel the handshake built (BLO-51065).
/// A time-scaled stand-in for linux-amt #391 (4 generations of 60 s).
#[tokio::test(flavor = "current_thread")]
async fn keepalive_requests_survive_a_relay_rotating_its_mac_secret() {
    use common::fake_relay::MacRotation;
    let relay = FakeRelay::bind("v4").await;
    relay.spawn_rotating_mac(
        synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"x"),
        MacRotation {
            period: Duration::from_millis(200),
            generations: 4,
        },
    );
    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .keepalive(Duration::from_secs(1))
        .build()
        .await
        .unwrap();
    let mut data_rx = gw.subscribe_data();
    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let start = tokio::time::Instant::now();
    let mut received = 0;
    let mut last = Duration::ZERO;
    while let Ok(Ok(_)) =
        tokio::time::timeout_at(start + Duration::from_millis(6_500), data_rx.recv()).await
    {
        received += 1;
        last = start.elapsed();
    }
    assert!(
        received >= 6,
        "data must keep arriving every cycle: {received}"
    );
    assert!(last >= Duration::from_secs(5), "data stopped at {last:?}");

    let types = relay.captured.lock().await.message_types.clone();
    let count = |t: u8| types.iter().filter(|&&x| x == t).count();
    assert_eq!(count(1), 1, "no re-handshake: {types:?}");
    assert!(count(3) >= 6, "one Request per cycle: {types:?}");
    gw.shutdown().await.unwrap();
}

/// The next message from a gateway, and the gateway's address.
async fn from_gateway(relay: &UdpSocket) -> (AmtMessage, SocketAddr) {
    let mut buf = [0u8; 2048];
    let (n, gateway) = tokio::time::timeout(Duration::from_secs(5), relay.recv_from(&mut buf))
        .await
        .expect("nothing from the gateway")
        .unwrap();
    (AmtMessage::decode(&buf[..n]).unwrap(), gateway)
}

/// An anycast deployment, up to the gateway's Request: the Discovery goes to
/// 127.0.0.1, and the relay answers it from its own address, which its
/// Advertisement names. Returns the gateway, that relay's socket, the
/// gateway's address and the Request Nonce.
///
/// 127.0.0.2 is configured on Linux and not on a stock macOS; CI is Linux.
async fn requesting_through_anycast() -> (AsyncAmtGateway, UdpSocket, SocketAddr, u32) {
    let anycast = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = anycast.local_addr().unwrap().port();
    let relay = UdpSocket::bind(("127.0.0.2", port)).await.unwrap();

    let gw = AsyncAmtGateway::builder("127.0.0.1".parse().unwrap())
        .relay_port(port)
        .keepalive(Duration::from_secs(1))
        .build()
        .await
        .unwrap();
    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let (AmtMessage::RelayDiscovery { nonce }, gateway) = from_gateway(&anycast).await else {
        panic!("expected a Relay Discovery");
    };
    let relay_address = "127.0.0.2".parse().unwrap();
    let advertisement = AmtMessage::RelayAdvertisement {
        nonce,
        relay_address,
    };
    relay
        .send_to(&advertisement.encode(), gateway)
        .await
        .unwrap();
    let (AmtMessage::Request { request_nonce, .. }, _) = from_gateway(&relay).await else {
        panic!("expected a Request");
    };
    (gw, relay, gateway, request_nonce)
}

fn query(request_nonce: u32, response_mac: [u8; 6]) -> Vec<u8> {
    AmtMessage::MembershipQuery {
        request_nonce,
        response_mac,
        query_data: vec![0x11; 12],
        gateway_address: None,
    }
    .encode()
}

/// RFC 7450 §5.2.3.5.4: a Query counts only from the relay the Request went to,
/// even with the right nonce.
#[tokio::test(flavor = "current_thread")]
async fn a_query_from_another_sender_is_ignored() {
    let (_gw, relay, gateway, nonce) = requesting_through_anycast().await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    other.send_to(&query(nonce, [9; 6]), gateway).await.unwrap();
    relay.send_to(&query(nonce, [1; 6]), gateway).await.unwrap();

    let (AmtMessage::MembershipUpdate { response_mac, .. }, _) = from_gateway(&relay).await else {
        panic!("expected a Membership Update");
    };
    assert_eq!(response_mac, [1; 6], "the Update answers the relay's Query");
}

/// RFC 7450 §5.2.3.3: Multicast Data counts only from the relay in use.
#[tokio::test(flavor = "current_thread")]
async fn data_from_another_sender_is_ignored() {
    let (gw, relay, gateway, nonce) = requesting_through_anycast().await;
    let mut data_rx = gw.subscribe_data();
    relay.send_to(&query(nonce, [1; 6]), gateway).await.unwrap();
    from_gateway(&relay).await;

    let data = |payload: &[u8]| {
        let ip_packet = synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, payload);
        AmtMessage::MulticastData { ip_packet }.encode()
    };
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    other.send_to(&data(b"other"), gateway).await.unwrap();
    // Discovery is over, so not even the start of an Advertisement counts.
    other.send_to(&[2], gateway).await.unwrap();
    relay.send_to(&data(b"relay"), gateway).await.unwrap();

    let evt = tokio::time::timeout(Duration::from_secs(5), data_rx.recv())
        .await
        .expect("timed out waiting for the relay's data")
        .unwrap();
    assert_eq!(&evt.payload[..], b"relay");
    assert_eq!(
        gw.rx_datagrams(),
        3,
        "the Advertisement, the Query and the relay's data"
    );
}

/// The query timer (RFC 7450 §5.2.3.5.4) also runs while datagrams keep
/// arriving, whoever sends them. The sender never pauses, so the gateway's
/// socket is never empty, even on a busy machine.
#[tokio::test(flavor = "current_thread")]
async fn keepalive_requests_continue_under_steady_traffic() {
    let (_gw, relay, gateway, nonce) = requesting_through_anycast().await;
    relay.send_to(&query(nonce, [1; 6]), gateway).await.unwrap();
    from_gateway(&relay).await;

    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(async move { while other.send_to(&[6], gateway).await.is_ok() {} });
    for _ in 0..3 {
        let (message, _) = from_gateway(&relay).await;
        assert!(matches!(message, AmtMessage::Request { .. }), "{message:?}");
    }
}

/// A log sink for one test's `tracing` subscriber.
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Log {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A relay that answers every Request from another port: the gateway gives up,
/// and says once, at WARN, that the sender check is the likely cause. Takes the
/// whole handshake budget, about 20 s.
#[tokio::test(flavor = "current_thread")]
async fn giving_up_names_the_ignored_sender_once() {
    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gw = AsyncAmtGateway::builder("127.0.0.1".parse().unwrap())
        .relay_port(relay.local_addr().unwrap().port())
        .build()
        .await
        .unwrap();
    gw.subscribe(
        "232.0.0.1".parse().unwrap(),
        Some("10.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let serve = async {
        let mut buf = [0u8; 2048];
        loop {
            let (n, gateway) = relay.recv_from(&mut buf).await.unwrap();
            match AmtMessage::decode(&buf[..n]).unwrap() {
                AmtMessage::RelayDiscovery { nonce } => {
                    let advertisement = AmtMessage::RelayAdvertisement {
                        nonce,
                        relay_address: "127.0.0.1".parse().unwrap(),
                    };
                    relay
                        .send_to(&advertisement.encode(), gateway)
                        .await
                        .unwrap();
                }
                AmtMessage::Request { request_nonce, .. } => {
                    other
                        .send_to(&query(request_nonce, [9; 6]), gateway)
                        .await
                        .unwrap();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    };
    let gave_up = async {
        while !log.text().contains("gave up") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(40), async {
        tokio::select! {
            _ = serve => {}
            _ = gave_up => {}
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never gave up: {}", log.text()));
    gw.shutdown().await.unwrap();

    let text = log.text();
    let sender = format!("last_from={}", other.local_addr().unwrap());
    assert_eq!(text.lines().count(), 1, "one line for the attempt: {text}");
    for want in [
        "QueryFailed",
        "ignored=4",
        sender.as_str(),
        "another address or port",
    ] {
        assert!(text.contains(want), "no {want}: {text}");
    }
}

/// A stray datagram is no reason to blame the sender check when Discovery goes
/// unanswered, nor in a later attempt. Takes two handshake budgets, about 40 s.
#[tokio::test(flavor = "current_thread")]
async fn a_stray_datagram_is_not_blamed_for_another_give_up() {
    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );

    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gw = AsyncAmtGateway::builder("127.0.0.1".parse().unwrap())
        .relay_port(relay.local_addr().unwrap().port())
        .build()
        .await
        .unwrap();
    let group = "232.0.0.1".parse().unwrap();
    let source = Some("10.0.0.1".parse().unwrap());
    let gave_up = |error: &'static str| {
        let log = log.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(40), async {
                while !log.text().contains(error) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("no {error}: {}", log.text()));
        }
    };

    // Shaped like a Query, so the sender check counts it.
    let stray = [MessageType::MembershipQuery as u8, 0, 0, 0, 0, 0, 0, 0];

    gw.subscribe(group, source).await.unwrap();
    let (_, gateway) = from_gateway(&relay).await;
    other.send_to(&stray, gateway).await.unwrap();
    gave_up("DiscoveryFailed").await;

    // Another stray while Idle, then an attempt that Requests never answer.
    other.send_to(&stray, gateway).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Drop the unanswered Discoveries still queued on the relay socket.
    let mut buf = [0u8; 2048];
    while relay.try_recv_from(&mut buf).is_ok() {}
    gw.subscribe(group, source).await.unwrap();
    // Not from_gateway: its 5 s limit is the gap between Requests.
    let serve = async {
        loop {
            let (n, gateway) = relay.recv_from(&mut buf).await.unwrap();
            match AmtMessage::decode(&buf[..n]).unwrap() {
                AmtMessage::RelayDiscovery { nonce } => {
                    let advertisement = AmtMessage::RelayAdvertisement {
                        nonce,
                        relay_address: "127.0.0.1".parse().unwrap(),
                    };
                    relay
                        .send_to(&advertisement.encode(), gateway)
                        .await
                        .unwrap();
                }
                // Not a Query, so not the missing answer.
                _ => {
                    other.send_to(&[0; 8], gateway).await.unwrap();
                }
            }
        }
    };
    tokio::select! {
        _ = serve => {}
        _ = gave_up("QueryFailed") => {}
    }
    gw.shutdown().await.unwrap();

    let text = log.text();
    assert!(!text.contains("another address"), "{text}");
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_sends_the_owed_leave_even_if_its_future_is_dropped() {
    let relay = FakeRelay::bind("v4").await;
    let inner = synth_v4_udp([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"x");
    relay.spawn_without_teardown_support(inner);
    let gw = AsyncAmtGateway::builder(relay.addr.ip())
        .relay_port(relay.addr.port())
        .build()
        .await
        .expect("build gateway");
    let group = "232.0.0.1".parse().unwrap();
    let source = Some("10.0.0.1".parse().unwrap());
    let mut data_rx = gw.subscribe_data();
    gw.subscribe(group, source).await.expect("subscribe");
    tokio::time::timeout(Duration::from_secs(5), data_rx.recv())
        .await
        .expect("timed out waiting for DataEvent")
        .expect("broadcast closed");
    gw.unsubscribe(group, source).await.expect("unsubscribe");

    tokio::time::timeout(Duration::ZERO, gw.shutdown())
        .await
        .expect_err("shutdown waits for the leave retransmission");

    // The join, the leave and its retransmission.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let types = relay.captured.lock().await.message_types.clone();
            if types.iter().filter(|&&t| t == 5).count() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the owed leave never went out");
}
