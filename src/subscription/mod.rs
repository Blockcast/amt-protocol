//! Subscription Manager — Sans-I/O bookkeeping above AmtGateway.

pub mod event;
pub mod inner_packet;

pub use event::Event;

pub mod group;
pub use group::GroupState;

pub mod report;

mod query;
mod reassembly;
pub mod silence;
pub use reassembly::ReassemblyStats;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::{AdvertisedAddress, AmtConfig};
use crate::error::{AmtError, Result};
use crate::gateway::{AmtGateway, GatewayState, GroupKey};
use crate::messages::{AmtMessage, GatewayAddress};
use crate::platform::Platform;

/// Hard cap mirroring the IWA TS SharedAmtGateway limit.
pub const MAX_GROUPS_PER_TUNNEL: usize = 64;

/// Default timeouts (callers override via builder)
pub const DISCOVERY_TIMEOUT_MS: u64 = 5_000;
pub const REQUEST_TIMEOUT_MS: u64 = 5_000;
pub const MAX_DISCOVERY_RETRIES: u32 = 3;
/// Relay Discovery restarts that unanswered Requests may cause before the
/// manager gives up with `QueryFailed`.
///
/// A gateway that uses relay discovery and gets no Membership Query in time
/// "SHOULD stop waiting for a Membership Query message and restart relay
/// discovery" (RFC 7450 §5.2.3.5.3). That is a bound on a handshake that went
/// unanswered, and RFC 7450 gives the two solicitations of the handshake the
/// same retransmission rule (§5.2.3.4.3 for Relay Discovery, §5.2.3.5.3 for
/// Request), so it takes the budget an unanswered Discovery already has rather
/// than a number of its own. The live budget is `max_retransmissions()`
/// (`handshake_transmissions - 1`; 3 at the default of 4). With
/// `handshake_transmissions` of 1 (or 0) a lost Request does not rediscover.
pub const MAX_DISCOVERY_RESTARTS: u32 = MAX_DISCOVERY_RETRIES;

/// [Unsolicited Report Interval]: the retransmissions of a state-change report
/// are spaced at random over (0, this) (RFC 3376 §5.1 and §8.11, RFC 3810 §6.1
/// and §9.11, both "Default: 1 second"). The relay does not advertise it, and
/// RFC 7450 recommends the same 1 s for the repetitions of a Teardown
/// (§5.2.3.7.2), so the RFC value is the one both ends assume.
pub const UNSOLICITED_REPORT_INTERVAL_MS: u64 = 1_000;

pub struct SubscriptionManager<P: Platform> {
    inner: AmtGateway<P>,
    cfg: AmtConfig,
    groups: HashMap<GroupKey, GroupState>,
    pending: VecDeque<GroupKey>,
    last_discovery_at_ms: Option<u64>,
    last_request_at_ms: Option<u64>,
    /// When the last Membership Query was accepted. With `last_request_at_ms`
    /// it starts the query timer of RFC 7450 §5.2.3.5.4: while Active, the
    /// next keep-alive Request is due one interval after the later of the two.
    last_query_at_ms: Option<u64>,
    /// Timeout of the Discovery / Request last sent; see `draw_timeout_ms`.
    discovery_timeout_ms: u64,
    request_timeout_ms: u64,
    discovery_retries: u32,
    /// Retransmissions of the outstanding Request (`rfc7450_retransmit` only).
    request_retries: u32,
    /// The Discovery or Request last sent, which an RFC 7450 retransmission
    /// resends byte for byte.
    handshake_message: Vec<u8>,
    /// Relay Discovery restarts caused by unanswered Requests since the last
    /// Membership Query was accepted; see `MAX_DISCOVERY_RESTARTS`. Unlike
    /// `discovery_retries`, an Advertisement does not reset it: in the failure
    /// it bounds, every Discovery IS answered and only the Request is not.
    discovery_restarts: u32,
    /// The QRV of the last Membership Query accepted: the number of times to
    /// send each state-change report (RFC 7450 §5.1.4.8, §5.2.1), since "the
    /// host adopts the QRV value as its own Robustness Variable value"
    /// (§4.2.1.2). `None` when that Query encapsulated no IGMPv3/MLDv2 General
    /// Query with a non-zero QRV: the relay then gave no count, and a join is
    /// sent once, as it was before any retransmission existed.
    robustness: Option<u8>,
    /// Retransmissions of the latest join still owed, and when the next is
    /// due. A state-change report "is retransmitted [Robustness Variable] - 1
    /// more times, at intervals chosen at random from the range (0,
    /// [Unsolicited Report Interval])" (RFC 3376 §5.1, RFC 3810 §6.1).
    report_retransmissions: u8,
    next_report_retransmission_ms: Option<u64>,
    /// Leaves still owed their one retransmission, with when it is due. A
    /// current-state report cannot stand in for a lost leave.
    leave_retransmissions: Vec<(GroupKey, u64)>,
    /// Draws the retransmission delays; the inner gateway draws its nonces from
    /// the same source.
    platform: Arc<P>,
    out_queue: VecDeque<Event>,
    shutting_down: bool,
    /// True after shutdown() has been called. AsyncAmtGateway runtime uses
    /// this — not the inner AmtGateway state — to detect end-of-life,
    /// because the inner state machine only reaches Closed on the Active-
    /// path teardown.
    closed: bool,
    /// Multicast Data dropped by the (S,G) filter, by why it missed; see
    /// [`SubscriptionManager::filter_drops`].
    filter_drops: FilterDrops,
    reassembly: reassembly::Reassembler,
    silence: silence::SilenceWatch,
    /// When silence reconnects happened, for [`silence::SILENCE_DEAD_RECONNECTS`].
    silence_reconnects: Vec<u64>,
}

/// Inner packets [`SubscriptionManager::handle_datagram`] dropped because no
/// subscription matched them. The drop itself emits no event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilterDrops {
    /// No subscription names the packet's destination group.
    pub foreign_group: u64,
    /// The group is subscribed, but not from the packet's source.
    pub foreign_source: u64,
}

impl<P: Platform> SubscriptionManager<P> {
    pub fn new(cfg: AmtConfig, platform: Arc<P>) -> Self {
        let inner = AmtGateway::new(cfg.clone(), platform.clone());
        Self {
            inner,
            cfg,
            groups: HashMap::new(),
            pending: VecDeque::new(),
            last_discovery_at_ms: None,
            last_request_at_ms: None,
            last_query_at_ms: None,
            discovery_timeout_ms: DISCOVERY_TIMEOUT_MS,
            request_timeout_ms: REQUEST_TIMEOUT_MS,
            discovery_retries: 0,
            request_retries: 0,
            handshake_message: Vec::new(),
            discovery_restarts: 0,
            robustness: None,
            report_retransmissions: 0,
            next_report_retransmission_ms: None,
            leave_retransmissions: Vec::new(),
            platform,
            out_queue: VecDeque::new(),
            shutting_down: false,
            closed: false,
            filter_drops: FilterDrops::default(),
            reassembly: Default::default(),
            silence: Default::default(),
            silence_reconnects: Vec::new(),
        }
    }

    pub fn state(&self) -> GatewayState {
        self.inner.state()
    }
    pub fn relay_address(&self) -> Option<IpAddr> {
        self.inner.relay_address()
    }
    #[cfg(feature = "native")]
    pub(crate) fn request_nonce(&self) -> Option<u32> {
        self.inner.request_nonce()
    }
    pub fn relay_port(&self) -> u16 {
        self.inner.relay_port()
    }
    pub fn groups(&self) -> &HashMap<GroupKey, GroupState> {
        &self.groups
    }

    /// Running totals of Multicast Data the (S,G) filter dropped.
    pub fn filter_drops(&self) -> FilterDrops {
        self.filter_drops
    }

    /// Running totals of inner-fragment reassembly and its discards.
    pub fn reassembly_stats(&self) -> ReassemblyStats {
        self.reassembly.stats
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.out_queue.pop_front()
    }

    /// Subscribe to (group, source). Behavior depends on current state:
    /// - Idle: queues group, emits RelayDiscovery Transmit, transitions to Discovering.
    /// - Discovering / Requesting / Querying: queues group; will flush on HandshakeComplete.
    /// - Active: announces immediately via ALLOW_NEW_SOURCES Update (Task 1.10).
    pub fn subscribe(&mut self, key: GroupKey, now_ms: u64) -> Result<()> {
        if self.shutting_down || self.inner.state() == GatewayState::Closed {
            return Err(AmtError::ShutdownInProgress);
        }
        self.check_family(&key)?;
        // Dedup BEFORE cap — re-subscribing an existing (S,G) at cap must be
        // idempotent, not TunnelFull.
        let already_known =
            self.pending.iter().any(|k| k == &key) || self.groups.contains_key(&key);
        if !already_known {
            if self.groups.len() + self.pending.len() >= MAX_GROUPS_PER_TUNNEL {
                return Err(AmtError::TunnelFull);
            }
            self.pending.push_back(key.clone());
        }
        // A leave retransmitted after this join would undo it.
        self.leave_retransmissions.retain(|(k, _)| k != &key);
        match self.inner.state() {
            GatewayState::Idle => self.start_discovery(now_ms)?,
            GatewayState::Discovering | GatewayState::Requesting | GatewayState::Querying => { /* queued; handshake in flight */
            }
            GatewayState::Active => {
                // Move newly-queued group(s) from pending into groups + emit ALLOW Update.
                let mut joined = false;
                while let Some(key) = self.pending.pop_front() {
                    let mut state = GroupState::new(key.clone(), now_ms);
                    state.announced = true;
                    self.groups.insert(key.clone(), state);
                    self.emit_incremental_allow(&key)?;
                    joined = true;
                }
                if joined {
                    self.arm_report_retransmissions(now_ms);
                }
            }
            GatewayState::Closed => return Err(AmtError::ShutdownInProgress),
        }
        Ok(())
    }

    fn check_family(&self, key: &GroupKey) -> Result<()> {
        let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
        let relay_is_v4 = matches!(relay, IpAddr::V4(_));
        let group_is_v4 = matches!(key.group, IpAddr::V4(_));
        if relay_is_v4 != group_is_v4 {
            return Err(AmtError::FamilyMismatch);
        }
        if let Some(src) = key.source {
            let src_is_v4 = matches!(src, IpAddr::V4(_));
            if src_is_v4 != group_is_v4 {
                return Err(AmtError::FamilyMismatch);
            }
        }
        Ok(())
    }

    fn start_discovery(&mut self, now_ms: u64) -> Result<()> {
        self.handshake_message = self.inner.start_discovery()?.encode();
        self.transmit_handshake_message()?;
        self.last_discovery_at_ms = Some(now_ms);
        self.discovery_timeout_ms =
            self.draw_timeout_ms(self.discovery_retries, DISCOVERY_TIMEOUT_MS);
        Ok(())
    }

    fn transmit_handshake_message(&mut self) -> Result<()> {
        let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
        self.out_queue.push_back(Event::Transmit {
            dst: relay,
            port: self.inner.relay_port(),
            payload: self.handshake_message.clone(),
            keepalive: false,
        });
        Ok(())
    }

    /// Timeout for the transmission that follows `retries` retransmissions.
    /// Fixed (`fixed_ms`) unless `rfc7450_retransmit`, then random in
    /// [1 s, min(1 s * 2^retries, 120 s)] (RFC 7450 §5.2.3.4.3, §5.2.3.5.3).
    fn draw_timeout_ms(&self, retries: u32, fixed_ms: u64) -> u64 {
        if !self.cfg.rfc7450_retransmit {
            return fixed_ms;
        }
        const INITIAL_MS: u64 = 1_000;
        const MAXIMUM_MS: u64 = 120_000;
        let ceiling = (INITIAL_MS << retries.min(7)).min(MAXIMUM_MS);
        let mut b = [0u8; 4];
        self.platform.random_bytes(&mut b);
        let r = u32::from_be_bytes(b) as u64;
        INITIAL_MS + (ceiling - INITIAL_MS) * r / (u32::MAX as u64 + 1)
    }

    /// Retransmissions allowed per handshake exchange.
    fn max_retransmissions(&self) -> u32 {
        self.cfg.handshake_transmissions.saturating_sub(1)
    }

    /// RFC 8777 §4.2.2: a relay found with D=0 names the address for the
    /// Request; a D=1 relay is used as configured. Returns `false` when the address is
    /// refused. Side effect: `Ignore` (and the Validate-refused path in the
    /// caller) points the inner gateway back at the configured relay via
    /// `set_relay`.
    fn route_advertised(&mut self, advertised: IpAddr) -> bool {
        match &self.cfg.advertised_address {
            AdvertisedAddress::Adopt => true,
            AdvertisedAddress::Ignore => {
                self.inner
                    .set_relay(self.cfg.relay_address, self.cfg.relay_port);
                true
            }
            AdvertisedAddress::Validate(allow) => {
                let configured = self.cfg.relay_address;
                let unicast = match advertised {
                    IpAddr::V4(a) => !a.is_multicast() && a.octets()[0] < 240 && a.octets()[0] != 0,
                    IpAddr::V6(a) => !a.is_multicast() && !a.is_unspecified(),
                };
                configured.is_ipv4() == advertised.is_ipv4() && unicast && allow.allows(advertised)
            }
        }
    }

    /// Feed a raw datagram (received on the AMT control socket) into the manager.
    /// Drives state transitions and produces output events.
    ///
    /// The caller owns the socket, so it also checks the sender: Membership
    /// Queries and Multicast Data count only from the relay in use (RFC 7450
    /// §5.2.3.5.4, §5.2.3.3).
    pub fn handle_datagram(&mut self, bytes: &[u8], now_ms: u64) -> Result<()> {
        let msg = match AmtMessage::decode(bytes) {
            Ok(m) => m,
            Err(e) => {
                self.out_queue.push_back(Event::Warning(e));
                return Ok(());
            }
        };
        match msg {
            AmtMessage::RelayAdvertisement {
                nonce,
                relay_address,
            } => {
                self.handle_advertisement(nonce, relay_address, now_ms)?;
            }
            AmtMessage::MembershipQuery {
                request_nonce,
                response_mac,
                query_data,
                gateway_address,
            } => {
                self.handle_query(
                    request_nonce,
                    response_mac,
                    query_data,
                    gateway_address,
                    now_ms,
                )?;
            }
            AmtMessage::MulticastData { ip_packet } => {
                if self.inner.state() != GatewayState::Active {
                    self.out_queue
                        .push_back(Event::Warning(AmtError::UnexpectedMessage));
                    return Ok(());
                }
                self.handle_data(&ip_packet, now_ms);
            }
            _ => {
                self.out_queue
                    .push_back(Event::Warning(AmtError::UnexpectedMessage));
            }
        }
        Ok(())
    }

    fn handle_data(&mut self, ip_packet: &[u8], now_ms: u64) {
        // Any Multicast Data message shows the relay and the flow alive.
        self.silence.on_data(now_ms);
        let Ok(ip) = inner_packet::parse_ip(ip_packet) else {
            self.out_queue
                .push_back(Event::Warning(AmtError::MalformedInner));
            return;
        };
        // Filter by subscribed (S,G). The relay can deliver data for any (S,G)
        // on the tunnel, including ones we have NOT subscribed to (stale state
        // from another gateway sharing the tunnel, ASM noise, or a
        // misconfigured relay). Drop silently if not subscribed — the
        // manager's groups map is the source of truth. Filtering before
        // reassembly keeps unsubscribed fragments out of the buffers.
        let asm_key = GroupKey {
            group: ip.dst,
            source: None,
        };
        let ssm_key = GroupKey {
            group: ip.dst,
            source: Some(ip.src),
        };
        if !self.groups.contains_key(&ssm_key) && !self.groups.contains_key(&asm_key) {
            // Not a subscription we care about. No event; counted by why it
            // missed.
            let d = &mut self.filter_drops;
            if self.groups.keys().any(|k| k.group == ip.dst) {
                d.foreign_source = d.foreign_source.saturating_add(1);
            } else {
                d.foreign_group = d.foreign_group.saturating_add(1);
            }
            return;
        }
        let reassembled;
        let (protocol, datagram) = match ip.fragment {
            None => (ip.protocol, ip.payload),
            Some(fragment) => match self.reassembly.push(&ip, fragment, now_ms) {
                Some((protocol, bytes)) => {
                    reassembled = bytes;
                    (Some(protocol), reassembled.as_slice())
                }
                None => return,
            },
        };
        let parsed = match protocol {
            Some(inner_packet::IP_PROTOCOL_UDP) => {
                inner_packet::parse_udp(ip.src, ip.dst, datagram)
            }
            _ => Err(AmtError::MalformedInner),
        };
        self.out_queue.push_back(match parsed {
            Ok(p) => Event::Data {
                src: p.src,
                group: p.dst,
                src_port: p.src_port,
                dst_port: p.dst_port,
                payload: p.payload.to_vec(),
            },
            Err(e) => Event::Warning(e),
        });
    }

    fn handle_advertisement(
        &mut self,
        nonce: u32,
        relay_address: IpAddr,
        now_ms: u64,
    ) -> Result<()> {
        if self.inner.state() != GatewayState::Discovering {
            self.out_queue
                .push_back(Event::Warning(AmtError::UnexpectedMessage));
            return Ok(());
        }
        match self.inner.handle_advertisement(nonce, relay_address) {
            Ok(()) => {
                // Reset retry counter on successful Discovery — a later
                // re-Discovery should start its budget at 0, not at the
                // count left over from a previous successful handshake.
                self.discovery_retries = 0;
                self.last_discovery_at_ms = None;
                if !self.route_advertised(relay_address) {
                    // Candidate refused: back to Idle at the configured relay.
                    // Terminal like any other give-up: stays Idle until the caller
                    // subscribes again (no retry: the relay may keep advertising
                    // a refused address).
                    self.discovery_restarts = 0;
                    self.inner.reset();
                    self.inner
                        .set_relay(self.cfg.relay_address, self.cfg.relay_port);
                    self.out_queue
                        .push_back(Event::Warning(AmtError::DiscoveryFailed));
                    return Ok(());
                }
                self.send_request(now_ms)
            }
            Err(e) => {
                self.out_queue.push_back(Event::Warning(e));
                Ok(())
            }
        }
    }

    fn send_request(&mut self, now_ms: u64) -> Result<()> {
        // RFC 7450 §5.1.3.1 — P-flag selects the inner-protocol family of
        // the Membership Query the relay returns:
        //   false → IGMPv3 (for IPv4 SSM subscriptions)
        //   true  → MLDv2  (for IPv6 SSM subscriptions)
        // The relay's address family is the source of truth; mismatching it
        // makes the relay emit a Query the gateway can't reconcile with its
        // configured group/source, surfacing as QueryFailed.
        let want_mld = matches!(self.inner.relay_address(), Some(IpAddr::V6(_)));
        self.handshake_message = self.inner.request_membership(want_mld)?.encode();
        self.transmit_handshake_message()?;
        self.request_retries = 0;
        self.last_request_at_ms = Some(now_ms);
        self.request_timeout_ms = self.draw_timeout_ms(self.discovery_restarts, REQUEST_TIMEOUT_MS);
        Ok(())
    }

    fn handle_query(
        &mut self,
        nonce: u32,
        mac: [u8; 6],
        query_data: Vec<u8>,
        gateway_address: Option<GatewayAddress>,
        now_ms: u64,
    ) -> Result<()> {
        let initial_handshake = match self.inner.state() {
            GatewayState::Requesting => true,
            GatewayState::Active => false,
            _ => {
                self.out_queue
                    .push_back(Event::Warning(AmtError::UnexpectedMessage));
                return Ok(());
            }
        };
        let general_query = match self
            .inner
            .handle_query(nonce, mac, query_data, gateway_address)
        {
            Ok(general_query) => general_query,
            Err(e) => {
                self.out_queue.push_back(Event::Warning(e));
                return Ok(());
            }
        };
        // The Request was answered: the next unanswered one starts a fresh
        // restart budget, and the query timer restarts from here.
        self.discovery_restarts = 0;
        self.last_query_at_ms = Some(now_ms);
        self.silence.on_answer();
        self.robustness = query::querier_robustness(&general_query);
        // RFC 7450 §5.2.3.7.1: a Query reporting a gateway endpoint other than
        // the one the last Update was sent from means the relay still forwards
        // to the tunnel at the old one. Tear it down ahead of the Update that
        // creates the tunnel at the new one (Figure 8), and before building
        // that Update, which makes this Query the one a Teardown copies.
        if let Some(teardown) = self.inner.rebind_teardown() {
            let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
            self.out_queue.push_back(Event::Transmit {
                dst: relay,
                port: self.inner.relay_port(),
                payload: teardown.encode(),
                keepalive: false,
            });
        }
        if initial_handshake {
            // Flush pending into groups map only when the tunnel first becomes active.
            while let Some(key) = self.pending.pop_front() {
                self.groups
                    .insert(key.clone(), GroupState::new(key, now_ms));
            }
        }
        // Event-emit ORDER is part of the public contract: Transmit(Update)
        // FIRST, HandshakeComplete SECOND. Consumers that want to know "tunnel
        // is up" via HandshakeComplete must drain in-order; they will have
        // already enqueued the Update for transmission by the time they see
        // the signal. Consumers that want "tunnel is up AND Update sent"
        // semantics get exactly that. Flipping this order would let a consumer
        // gate on HandshakeComplete and then drop the Update. A Teardown owed
        // above precedes the Update, but is never owed on the initial
        // handshake: no Update was sent before it, so no tunnel exists yet.
        //
        // Nothing else depends on this order. In particular the keep-alive
        // witness does not: the Update carries its own `keepalive` label.
        self.transmit_current_state_report(!initial_handshake)?;
        if initial_handshake {
            // This Update is the first report of every join queued during the
            // handshake. A re-Query's Update while Active is a current-state
            // report answering a Query, which RFC 3376 §5.2 does not repeat.
            self.arm_report_retransmissions(now_ms);
            self.out_queue.push_back(Event::HandshakeComplete);
        }
        Ok(())
    }

    /// Queue a Membership Update carrying the current-state report of every
    /// group. `keepalive` labels the event for consumers that count
    /// keep-alives: false for the initial Update that completes the handshake,
    /// true for the Update answering every later Query, i.e. the relay's reply
    /// to a query-timer Request. Robustness retransmissions of a join are not
    /// keep-alives either: see `retransmit_join_report`.
    fn transmit_current_state_report(&mut self, keepalive: bool) -> Result<()> {
        let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
        let port = self.inner.relay_port();
        let report = match relay {
            IpAddr::V4(_) => {
                crate::subscription::report::build_current_state_v4(self.groups.keys())?
            }
            IpAddr::V6(_) => {
                crate::subscription::report::build_current_state_v6(self.groups.keys())?
            }
        };
        let msg = self.inner.send_update(report)?;
        for g in self.groups.values_mut() {
            g.announced = true;
        }
        self.out_queue.push_back(Event::Transmit {
            dst: relay,
            port,
            payload: msg.encode(),
            keepalive,
        });
        Ok(())
    }

    /// A join was just reported: owe it [Robustness Variable] - 1 more
    /// transmissions (RFC 3376 §5.1, RFC 3810 §6.1; RFC 7450 §5.2.1 makes the
    /// relay's QRV that variable). A later join restarts the count, as a new
    /// state change "becomes the first of [Robustness Variable] transmissions"
    /// (RFC 3376 §5.1).
    fn arm_report_retransmissions(&mut self, now_ms: u64) {
        self.report_retransmissions = self.robustness.map_or(0, |qrv| qrv.saturating_sub(1));
        self.next_report_retransmission_ms = (self.report_retransmissions > 0)
            .then(|| now_ms + self.report_retransmission_delay_ms());
    }

    /// Uniform over the open interval (0, [Unsolicited Report Interval]), in
    /// whole milliseconds (RFC 3376 §5.1).
    fn report_retransmission_delay_ms(&self) -> u64 {
        let mut draw = [0u8; 4];
        self.platform.random_bytes(&mut draw);
        1 + u64::from(u32::from_be_bytes(draw)) % (UNSOLICITED_REPORT_INTERVAL_MS - 1)
    }

    /// Send the next owed retransmission of the latest join.
    ///
    /// It carries the current-state report of every group, rebuilt at the
    /// moment it is sent, rather than a copy of the first transmission: a group
    /// that left since is not re-joined by it, and one that joined since is
    /// included. After a handshake that is what the first transmission was.
    /// After a join while Active it stands in for that join's ALLOW record,
    /// which for an SSM join is no change of effect: a router moves to the same
    /// state on IS_IN(B) as on ALLOW(B), from INCLUDE (RFC 3376 §6.4.1, §6.4.2)
    /// or EXCLUDE mode; an ASM join's record is IS_EX({}) either way
    /// (`report::build_allow_v4`). It is labelled as no keep-alive and leaves
    /// the keep-alive schedule alone: it repeats a join, and is no evidence
    /// that the tunnel survived an interval.
    fn retransmit_join_report(&mut self, now_ms: u64) -> Result<()> {
        self.next_report_retransmission_ms = None;
        if self.groups.is_empty() {
            // Everything left meanwhile: an Update with no subscription in it
            // is one a gateway SHOULD NOT send (RFC 7450 §5.2.3.5.1).
            self.report_retransmissions = 0;
            return Ok(());
        }
        self.report_retransmissions -= 1;
        self.transmit_current_state_report(false)?;
        if self.report_retransmissions > 0 {
            self.next_report_retransmission_ms =
                Some(now_ms + self.report_retransmission_delay_ms());
        }
        Ok(())
    }

    /// Unsubscribe from a (group, source). In Active state, emits an incremental
    /// leave Update and owes it one retransmission after under
    /// [`UNSOLICITED_REPORT_INTERVAL_MS`], as the IWA gateway does, whatever the
    /// relay's QRV. Joining the same (group, source) again drops it; leaving the
    /// last group does not. A caller that shuts down once no group is left
    /// therefore ticks until [`Self::next_wakeup_ms`] is `None` first. In all
    /// other states, just removes from groups/pending. Unknown keys are a silent
    /// no-op.
    pub fn unsubscribe(&mut self, key: &GroupKey, now_ms: u64) -> Result<()> {
        if self.shutting_down {
            return Err(AmtError::ShutdownInProgress);
        }
        // Drop from pending first (covers pre-handshake removal).
        self.pending.retain(|k| k != key);
        let was_announced = self
            .groups
            .remove(key)
            .map(|g| g.announced)
            .unwrap_or(false);
        if self.groups.is_empty() {
            // No subscription is left for an owed join retransmission to repeat.
            self.report_retransmissions = 0;
            self.next_report_retransmission_ms = None;
        }
        if !was_announced || self.inner.state() != GatewayState::Active {
            return Ok(());
        }
        if self.transmit_leave(key)? {
            let due = now_ms + self.report_retransmission_delay_ms();
            self.leave_retransmissions.push((key.clone(), due));
        }
        Ok(())
    }

    /// Whether shutdown must still wait for an owed leave retransmission,
    /// which only goes out while Active. A relay that takes the Teardown gets
    /// the owed leaves now instead.
    #[cfg(feature = "native")]
    pub(crate) fn leave_holds_shutdown(&mut self) -> Result<bool> {
        if self.inner.state() == GatewayState::Active && self.inner.takes_teardown() {
            for (key, _) in std::mem::take(&mut self.leave_retransmissions) {
                self.transmit_leave(&key)?;
            }
        }
        Ok(!self.leave_retransmissions.is_empty())
    }

    /// Queue the Update that leaves `key`, built from the groups still joined.
    /// `false`: there is nothing to leave.
    fn transmit_leave(&mut self, key: &GroupKey) -> Result<bool> {
        let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
        let remaining: Vec<Option<IpAddr>> = self
            .groups
            .keys()
            .filter(|k| k.group == key.group)
            .map(|k| k.source)
            .collect();
        if remaining.contains(&None) {
            // An any-source join still holds the group at EXCLUDE {}: there is
            // nothing to leave, and a BLOCK would exclude the source for it.
            return Ok(false);
        }
        let report = if key.source.is_none() && !remaining.is_empty() {
            // The any-source join left; the group stays joined to the sources.
            let mut sources: Vec<IpAddr> = remaining.into_iter().flatten().collect();
            sources.sort();
            report::build_to_include(key.group, &sources)?
        } else {
            match relay {
                IpAddr::V4(_) => report::build_block_v4(key)?,
                IpAddr::V6(_) => report::build_block_v6(key)?,
            }
        };
        let msg = self.inner.send_update(report)?;
        self.out_queue.push_back(Event::Transmit {
            dst: relay,
            port: self.inner.relay_port(),
            payload: msg.encode(),
            keepalive: false,
        });
        Ok(true)
    }

    fn emit_incremental_allow(&mut self, key: &GroupKey) -> Result<()> {
        let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
        let report = match relay {
            IpAddr::V4(_) => crate::subscription::report::build_allow_v4(key)?,
            IpAddr::V6(_) => crate::subscription::report::build_allow_v6(key)?,
        };
        let msg = self.inner.send_update(report)?;
        self.out_queue.push_back(Event::Transmit {
            dst: relay,
            port: self.inner.relay_port(),
            payload: msg.encode(),
            keepalive: false,
        });
        Ok(())
    }

    /// Advance time-driven state: keep-alive Requests, Discovery/Request retries.
    pub fn tick(&mut self, now_ms: u64) -> Result<()> {
        if self.shutting_down {
            return Ok(());
        }
        if self.silence_step(now_ms)? {
            return Ok(());
        }
        // 1. Discovery retry / give-up.
        if self.inner.state() == GatewayState::Discovering {
            if let Some(t) = self.last_discovery_at_ms {
                if now_ms.saturating_sub(t) >= self.discovery_timeout_ms {
                    if self.discovery_retries < self.max_retransmissions() {
                        self.discovery_retries += 1;
                        if self.cfg.rfc7450_retransmit {
                            // §5.2.3.4.5: the same nonce, so an Advertisement
                            // answering an earlier transmission still counts.
                            self.transmit_handshake_message()?;
                            self.last_discovery_at_ms = Some(now_ms);
                            self.discovery_timeout_ms =
                                self.draw_timeout_ms(self.discovery_retries, DISCOVERY_TIMEOUT_MS);
                        } else {
                            // Start over, with a new nonce.
                            self.inner.reset();
                            self.start_discovery(now_ms)?;
                        }
                        return Ok(());
                    } else {
                        self.inner.reset();
                        self.discovery_retries = 0;
                        self.discovery_restarts = 0;
                        self.last_discovery_at_ms = None;
                        self.out_queue
                            .push_back(Event::Warning(AmtError::DiscoveryFailed));
                        return Ok(());
                    }
                }
            }
            return Ok(());
        }
        // 2. Unanswered Request: restart relay discovery (RFC 7450 §5.2.3.5.3),
        //    up to max_retransmissions() times, then give up to Idle. Before
        //    this a single lost Request -- or its lost Query -- parked the
        //    manager in Idle for good: nothing re-armed it, so a subscription
        //    queued during the handshake was never announced at all.
        //
        //    The new Discovery goes to the configured Relay Discovery Address
        //    (§5.2.2.1), not to the relay the last Advertisement named: the
        //    point of restarting is to locate a relay that answers (§5.2.3.5.3),
        //    and the new handshake mints a new Request nonce, so an answer to
        //    the abandoned Request that arrives late fails the nonce check
        //    instead of being taken for the new one.
        if self.inner.state() == GatewayState::Requesting {
            if let Some(t) = self.last_request_at_ms {
                if now_ms.saturating_sub(t) >= self.request_timeout_ms {
                    // §5.2.3.5.3: with RFC 7450 timers the saved Request is
                    // retransmitted, so a late Query still counts. The caller
                    // chooses what follows: rediscovery, or another relay.
                    let rfc7450 = self.cfg.rfc7450_retransmit;
                    if rfc7450 && self.request_retries < self.max_retransmissions() {
                        self.request_retries += 1;
                        self.transmit_handshake_message()?;
                        self.last_request_at_ms = Some(now_ms);
                        self.request_timeout_ms =
                            self.draw_timeout_ms(self.request_retries, REQUEST_TIMEOUT_MS);
                        return Ok(());
                    }
                    // Back to the configured address: the relay an
                    // Advertisement named has not answered.
                    self.inner.reset();
                    self.inner
                        .set_relay(self.cfg.relay_address, self.cfg.relay_port);
                    self.last_request_at_ms = None;
                    if !rfc7450 && self.discovery_restarts < self.max_retransmissions() {
                        self.discovery_restarts += 1;
                        self.start_discovery(now_ms)?;
                    } else {
                        self.discovery_restarts = 0;
                        self.out_queue
                            .push_back(Event::Warning(AmtError::QueryFailed));
                    }
                }
            }
            return Ok(());
        }
        // 3. Retransmissions: the unanswered Request, each due leave, then the
        //    latest join's next one.
        if self.inner.state() == GatewayState::Active {
            if self
                .request_retransmission_ms()
                .is_some_and(|due| now_ms >= due)
            {
                self.request_retries += 1;
                self.transmit_handshake_message()?;
                self.last_request_at_ms = Some(now_ms);
                self.request_timeout_ms =
                    self.draw_timeout_ms(self.request_retries, REQUEST_TIMEOUT_MS);
            }
            while let Some(i) = self
                .leave_retransmissions
                .iter()
                .position(|(_, due)| now_ms >= *due)
            {
                let (key, _) = self.leave_retransmissions.remove(i);
                self.transmit_leave(&key)?;
            }
            if let Some(due) = self.next_report_retransmission_ms {
                if now_ms >= due {
                    self.retransmit_join_report(now_ms)?;
                }
            }
        }
        // 4. Query timer (RFC 7450 §5.2.3.5.4-5): re-run the membership query
        //    procedure, i.e. send a Request. The relay's answering Query
        //    carries a fresh Response MAC, and `handle_query` answers it with
        //    the current-state Update, which is the keep-alive. Refreshing
        //    with bare Updates instead reused the handshake's MAC for the life
        //    of the tunnel, which a relay rotating its MAC secret (§5.3.6)
        //    eventually refuses (BLO-51065).
        if let Some(due) = self.query_timer_deadline_ms() {
            if now_ms >= due {
                self.send_request(now_ms)?;
            }
        }
        Ok(())
    }

    /// Act on the silence watch (see [`silence`]). Returns true when it started a
    /// new Discovery, which ends this tick.
    fn silence_step(&mut self, now_ms: u64) -> Result<bool> {
        // Only a tunnel with a subscription is watched.
        if self.inner.state() != GatewayState::Active || self.groups.is_empty() {
            self.silence.disarm();
            if self.groups.is_empty() {
                self.silence_reconnects.clear();
            }
            return Ok(false);
        }
        let mut b = [0u8; 4];
        self.platform.random_bytes(&mut b);
        let jitter = u32::from_be_bytes(b) as u64 % silence::SILENCE_JITTER_MS;
        match self.silence.step(now_ms, jitter) {
            silence::SilenceAction::None => {}
            silence::SilenceAction::Request => {
                if self.send_request(now_ms).is_err() {
                    self.silence.unsent();
                    // No Request went out: start the silence anew so the tick
                    // does not retry at once and spin.
                    self.silence.hold(now_ms);
                }
            }
            silence::SilenceAction::Resend => self.transmit_handshake_message()?,
            silence::SilenceAction::Reconnect => {
                self.silence_reconnects
                    .retain(|t| now_ms.saturating_sub(*t) < silence::SILENCE_DEAD_WINDOW_MS);
                self.silence_reconnects.push(now_ms);
                if self.silence_reconnects.len() >= silence::SILENCE_DEAD_RECONNECTS {
                    // This manager knows one configured address; a caller that has
                    // another relay to take acts on this warning.
                    self.out_queue
                        .push_back(Event::Warning(AmtError::RelayDead));
                }
                // The configured address, so an anycast one reaches the next relay.
                self.inner.reset();
                self.inner
                    .set_relay(self.cfg.relay_address, self.cfg.relay_port);
                self.last_request_at_ms = None;
                self.discovery_retries = 0;
                self.start_discovery(now_ms)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// When the Request still waiting for its Query is next resent while Active
    /// (RFC 7450 §5.2.3.5.3). Until it is answered, a relay that keeps only the
    /// latest pair refuses the one our Updates and Teardown still carry.
    fn request_retransmission_ms(&self) -> Option<u64> {
        let sent = self.last_request_at_ms?;
        // The silence probe resends its own Request; a second timer would double it.
        if self.inner.state() != GatewayState::Active
            || self.silence.probing()
            || self.last_query_at_ms >= Some(sent)
            || self.request_retries >= self.max_retransmissions()
        {
            return None;
        }
        Some(sent + self.request_timeout_ms)
    }

    /// When the query timer next fires while Active, if it is armed. Once the
    /// retransmissions of a lost Request or Query run out, it sends a new
    /// Request one interval after the last one.
    fn query_timer_deadline_ms(&self) -> Option<u64> {
        if self.inner.state() != GatewayState::Active || self.groups.is_empty() {
            return None;
        }
        let interval_ms = (self.cfg.keepalive_interval_secs as u64) * 1000;
        if interval_ms == 0 {
            return None;
        }
        let since = self.last_query_at_ms.max(self.last_request_at_ms)?;
        Some(since + interval_ms)
    }

    /// Earliest future wall-clock (ms) at which a `tick(now_ms)` call would emit work,
    /// or `None` if no timer is armed. Caller uses this to drive `sleep_until`.
    pub fn next_wakeup_ms(&self) -> Option<u64> {
        let mut candidates: Vec<u64> = Vec::with_capacity(3);
        if self.inner.state() == GatewayState::Discovering {
            if let Some(t) = self.last_discovery_at_ms {
                candidates.push(t + self.discovery_timeout_ms);
            }
        }
        if self.inner.state() == GatewayState::Requesting {
            if let Some(t) = self.last_request_at_ms {
                candidates.push(t + self.request_timeout_ms);
            }
        }
        if let Some(t) = self.query_timer_deadline_ms() {
            candidates.push(t);
        }
        candidates.extend(self.request_retransmission_ms());
        if self.inner.state() == GatewayState::Active && !self.groups.is_empty() {
            candidates.extend(self.silence.deadline());
        }
        if self.inner.state() == GatewayState::Active {
            if let Some(t) = self.next_report_retransmission_ms {
                candidates.push(t);
            }
            candidates.extend(self.leave_retransmissions.iter().map(|(_, due)| *due));
        }
        candidates.into_iter().min()
    }

    /// Initiate teardown. If currently Active, emits a Teardown Transmit and
    /// transitions to Closed. From any non-Active state, transitions straight
    /// to Closed without emitting wire traffic. Subsequent subscribe()/unsubscribe()
    /// calls return ShutdownInProgress. After shutdown(), `is_closed()` returns
    /// true so the AsyncAmtGateway runtime can break out of its select loop.
    ///
    /// Active against a relay whose last Membership Query left the G flag
    /// unset also closes without wire traffic: that relay does not support
    /// Teardown, and a Teardown without the Gateway Address fields it
    /// authenticates against could never be accepted (RFC 7450 §5.1.4.5,
    /// §5.3.3.5).
    ///
    /// A pending leave retransmission is dropped, as the IWA gateway drops it on
    /// destroy: the Teardown ends every membership of the tunnel. Against a
    /// relay without Teardown support the first leave is then the only one.
    /// `AsyncAmtGateway::shutdown` therefore sends it before calling this.
    pub fn shutdown(&mut self, _now_ms: u64) -> Result<()> {
        self.shutting_down = true;
        if self.inner.state() == GatewayState::Active {
            let relay = self.inner.relay_address().ok_or(AmtError::InvalidState)?;
            let teardown = if self.cfg.force_teardown {
                self.inner.send_forced_teardown()
            } else {
                self.inner.send_teardown()
            };
            match teardown {
                Ok(msg) => {
                    self.out_queue.push_back(Event::Transmit {
                        dst: relay,
                        port: self.inner.relay_port(),
                        payload: msg.encode(),
                        keepalive: false,
                    });
                    // inner.send_teardown() already advanced inner state to Closed.
                }
                Err(AmtError::NoGatewayAddress) => self.inner.reset(),
                Err(e) => return Err(e),
            }
        } else {
            // No wire traffic — but the manager must still expose "Closed"
            // semantics to its caller. inner.reset() returns to Idle (the
            // AmtGateway primitive has no public set-Closed). Track the
            // shutdown completion in the manager itself.
            self.inner.reset();
        }
        self.closed = true;
        Ok(())
    }

    /// True once `shutdown()` has been called.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    // Test helpers (only compiled into the test binary).
    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AddressPredicate;
    use crate::messages::AmtMessage;
    use crate::platform::test_platform::TestPlatform;

    fn mgr() -> SubscriptionManager<TestPlatform> {
        let cfg = AmtConfig::new("192.0.2.96".parse::<IpAddr>().unwrap(), Some(2268));
        SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()))
    }

    #[test]
    fn manager_starts_idle_empty() {
        let m = mgr();
        assert_eq!(m.state(), GatewayState::Idle);
        assert!(m.groups().is_empty());
        assert_eq!(
            m.relay_address(),
            Some("192.0.2.96".parse::<IpAddr>().unwrap())
        );
        assert_eq!(m.relay_port(), 2268);
    }

    #[test]
    fn poll_event_empty_initially() {
        let mut m = mgr();
        assert!(m.poll_event().is_none());
    }

    #[test]
    fn subscribe_in_idle_queues_and_starts_discovery() {
        let mut m = mgr();
        let group: IpAddr = "232.0.0.1".parse().unwrap();
        let source: IpAddr = "10.0.0.1".parse().unwrap();
        m.subscribe(
            GroupKey {
                group,
                source: Some(source),
            },
            1000,
        )
        .unwrap();

        assert_eq!(m.state(), GatewayState::Discovering);
        assert_eq!(m.groups().len(), 0, "group not announced yet");
        // pending queue has the group:
        assert_eq!(m.pending_len(), 1);

        // First event must be a Transmit of RelayDiscovery to the relay.
        let ev = m.poll_event().expect("expected one Transmit event");
        match ev {
            Event::Transmit {
                dst,
                port,
                payload,
                keepalive,
            } => {
                assert_eq!(dst, "192.0.2.96".parse::<IpAddr>().unwrap());
                assert_eq!(port, 2268);
                assert_eq!(payload[0], 0x01, "expected RelayDiscovery message type");
                assert!(!keepalive, "Discovery is not a keep-alive");
            }
            other => panic!("unexpected event: {:?}", other),
        }
    }

    #[test]
    fn subscribe_family_mismatch_rejected() {
        let mut m = mgr();
        let v6_group: IpAddr = "ff0e::1".parse().unwrap();
        let v4_source: IpAddr = "10.0.0.1".parse().unwrap();
        let err = m
            .subscribe(
                GroupKey {
                    group: v6_group,
                    source: Some(v4_source),
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(err, AmtError::FamilyMismatch);
    }

    #[test]
    fn subscribe_relay_family_mismatch_rejected() {
        let mut m = mgr(); // v4 relay
        let v6_group: IpAddr = "ff3e::1234".parse().unwrap();
        let v6_source: IpAddr = "2001:db8::1".parse().unwrap();
        let err = m
            .subscribe(
                GroupKey {
                    group: v6_group,
                    source: Some(v6_source),
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(err, AmtError::FamilyMismatch);
    }

    #[test]
    fn subscribe_when_full_returns_tunnelfull() {
        let mut m = mgr();
        for i in 0..MAX_GROUPS_PER_TUNNEL {
            let group: IpAddr = format!("232.0.0.{}", i + 1).parse().unwrap();
            m.subscribe(
                GroupKey {
                    group,
                    source: Some("10.0.0.1".parse().unwrap()),
                },
                1000,
            )
            .unwrap();
        }
        let group: IpAddr = "232.0.1.1".parse().unwrap();
        let err = m
            .subscribe(
                GroupKey {
                    group,
                    source: Some("10.0.0.1".parse().unwrap()),
                },
                1000,
            )
            .unwrap_err();
        assert_eq!(err, AmtError::TunnelFull);
    }

    #[test]
    fn subscribe_idempotent_at_cap() {
        // Fill to cap, then re-subscribe the FIRST one. Must succeed (idempotent),
        // not return TunnelFull.
        let mut m = mgr();
        let first_key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(first_key.clone(), 1000).unwrap();
        for i in 1..MAX_GROUPS_PER_TUNNEL {
            let group: IpAddr = format!("232.0.0.{}", i + 1).parse().unwrap();
            m.subscribe(
                GroupKey {
                    group,
                    source: Some("10.0.0.1".parse().unwrap()),
                },
                1000,
            )
            .unwrap();
        }
        // At cap. Re-sub of an existing key must be Ok and a no-op.
        m.subscribe(first_key, 2000)
            .expect("idempotent re-sub at cap must succeed");
    }

    #[test]
    fn subscribe_after_shutdown_rejected() {
        let mut m = mgr();
        m.shutdown(1000).unwrap();
        let err = m
            .subscribe(
                GroupKey {
                    group: "232.0.0.1".parse().unwrap(),
                    source: Some("10.0.0.1".parse().unwrap()),
                },
                1100,
            )
            .unwrap_err();
        assert_eq!(err, AmtError::ShutdownInProgress);
    }

    fn drain(m: &mut SubscriptionManager<TestPlatform>) -> Vec<Event> {
        let mut v = Vec::new();
        while let Some(ev) = m.poll_event() {
            v.push(ev);
        }
        v
    }

    fn discovery_nonce_from(events: &[Event]) -> u32 {
        for ev in events {
            if let Event::Transmit { payload, .. } = ev {
                if payload[0] == 0x01 {
                    return u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                }
            }
        }
        panic!("no RelayDiscovery transmit in events: {:?}", events);
    }

    #[test]
    fn advertisement_advances_to_requesting() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key, 1000).unwrap();
        let initial = drain(&mut m);
        let nonce = discovery_nonce_from(&initial);

        let advert = AmtMessage::RelayAdvertisement {
            nonce,
            relay_address: "192.0.2.96".parse::<IpAddr>().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();

        assert_eq!(m.state(), GatewayState::Requesting);
        let events = drain(&mut m);
        let req = events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x03 => Some(payload.clone()),
                _ => None,
            })
            .expect("expected a Request transmit");
        // Relay address is IPv4 (192.0.2.96) → P-flag MUST be 0 per RFC 7450
        // §5.1.3.1 so the relay returns an IGMPv3 General Query, not MLDv2.
        assert_eq!(req[1] & 0x80, 0x00, "P-flag MUST be 0 for IPv4 relay");
    }

    #[test]
    fn advertisement_with_wrong_nonce_warns_no_transition() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key, 1000).unwrap();
        drain(&mut m);

        let advert = AmtMessage::RelayAdvertisement {
            nonce: 0xDEAD_BEEF,
            relay_address: "192.0.2.96".parse::<IpAddr>().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        assert_eq!(
            m.state(),
            GatewayState::Discovering,
            "state must not advance on bad nonce"
        );
        let events = drain(&mut m);
        assert!(events.iter().any(|ev| matches!(ev, Event::Warning(_))));
    }

    #[test]
    fn query_with_wrong_nonce_warns_no_transition() {
        // The spec's "mac_drift_on_data_warns" was misnamed:
        // AmtMessage::MulticastData carries no nonce / response_mac on the wire
        // (per messages.rs:167-174 — just type/reserved/ip_packet). The validation
        // we DO want is on MembershipQuery: a Query whose request_nonce does not
        // match our outstanding nonce must Warning + leave state in Requesting.
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key, 1000).unwrap();
        let initial = drain(&mut m);
        let disc_nonce = discovery_nonce_from(&initial);
        let advert = AmtMessage::RelayAdvertisement {
            nonce: disc_nonce,
            relay_address: "192.0.2.96".parse::<IpAddr>().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        let _ = drain(&mut m);

        // Inject a Query with the WRONG nonce.
        let bad_query = AmtMessage::MembershipQuery {
            request_nonce: 0xDEAD_BEEF,
            response_mac: [0xAA; 6],
            query_data: vec![0; 12],
            gateway_address: None,
        };
        m.handle_datagram(&bad_query.encode(), 1200).unwrap();

        assert_eq!(
            m.state(),
            GatewayState::Requesting,
            "state must not advance"
        );
        let events = drain(&mut m);
        assert!(events.iter().any(|ev| matches!(ev, Event::Warning(_))));
        assert!(!events
            .iter()
            .any(|ev| matches!(ev, Event::HandshakeComplete)));
    }

    #[test]
    fn query_flushes_pending_into_one_update_v4() {
        let mut m = mgr();
        let k1 = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        let k2 = GroupKey {
            group: "232.0.0.2".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(k1.clone(), 1000).unwrap();
        m.subscribe(k2.clone(), 1010).unwrap();
        let initial = drain(&mut m);
        let disc_nonce = discovery_nonce_from(&initial);

        let advert = AmtMessage::RelayAdvertisement {
            nonce: disc_nonce,
            relay_address: "192.0.2.96".parse::<IpAddr>().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        let after_advert = drain(&mut m);
        let req_nonce = after_advert
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x03 => {
                    Some(u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]))
                }
                _ => None,
            })
            .expect("expected Request transmit");

        // Synthesize a MembershipQuery and feed it in.
        let query = AmtMessage::MembershipQuery {
            request_nonce: req_nonce,
            response_mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            query_data: vec![0x11; 12],
            gateway_address: None,
        };
        m.handle_datagram(&query.encode(), 1200).unwrap();

        assert_eq!(m.state(), GatewayState::Active);
        assert_eq!(m.groups().len(), 2, "pending must flush to groups");
        assert_eq!(m.pending_len(), 0);

        let events = drain(&mut m);
        let update = events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x05 => Some(payload.clone()),
                _ => None,
            })
            .expect("expected MembershipUpdate transmit");
        // Update layout: 12B AMT header + 24B IPv4(RA) envelope + IGMPv3 body.
        // Skip AMT + IPv4 to land on the IGMPv3 report.
        let report = &update[12 + 24..];
        assert_eq!(report[0], 0x22, "IGMPv3 report type");
        assert_eq!(u16::from_be_bytes([report[6], report[7]]), 2);

        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::HandshakeComplete)));
    }

    /// The Gateway Address fields `drive_to_active`'s relay reports: it
    /// supports Teardown, and saw the gateway at this (post-NAT) endpoint.
    fn relay_observed_gateway() -> GatewayAddress {
        GatewayAddress::from(
            "198.51.100.7:40001"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        )
    }

    fn drive_to_active(m: &mut SubscriptionManager<TestPlatform>, key: GroupKey) -> u32 {
        drive_to_active_via(m, key, Some(relay_observed_gateway()))
    }

    /// `drive_to_active` against a relay whose Query carries
    /// `gateway_address` (`None`: G flag unset, no Teardown support).
    fn drive_to_active_via(
        m: &mut SubscriptionManager<TestPlatform>,
        key: GroupKey,
        gateway_address: Option<GatewayAddress>,
    ) -> u32 {
        drive_to_active_querying(m, key, gateway_address, vec![0x11; 12])
    }

    /// `drive_to_active_via` with `general_query` as the datagram the Query
    /// encapsulates, against a relay advertising the configured address. The
    /// Query arrives, and the handshake's Update goes out, at 1200.
    fn drive_to_active_querying(
        m: &mut SubscriptionManager<TestPlatform>,
        key: GroupKey,
        gateway_address: Option<GatewayAddress>,
        general_query: Vec<u8>,
    ) -> u32 {
        m.subscribe(key, 1000).unwrap();
        let initial = drain(m);
        let disc_nonce = discovery_nonce_from(&initial);
        let advert = AmtMessage::RelayAdvertisement {
            nonce: disc_nonce,
            relay_address: m.relay_address().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        let after_advert = drain(m);
        let req_nonce = after_advert
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x03 => {
                    Some(u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]))
                }
                _ => None,
            })
            .unwrap();
        let query = AmtMessage::MembershipQuery {
            request_nonce: req_nonce,
            response_mac: [0; 6],
            query_data: general_query,
            gateway_address,
        };
        m.handle_datagram(&query.encode(), 1200).unwrap();
        drain(m);
        req_nonce
    }

    /// The Membership Updates among `events`, decoded, with their keep-alive
    /// labels.
    fn updates(events: &[Event]) -> Vec<(AmtMessage, bool)> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Transmit {
                    payload, keepalive, ..
                } if payload[0] == 0x05 => Some((AmtMessage::decode(payload).unwrap(), *keepalive)),
                _ => None,
            })
            .collect()
    }

    fn report_of(update: &AmtMessage) -> &[u8] {
        match update {
            AmtMessage::MembershipUpdate { report_data, .. } => report_data,
            other => panic!("expected a MembershipUpdate, got {other:?}"),
        }
    }

    fn ssm(group: &str, source: &str) -> GroupKey {
        GroupKey {
            group: group.parse().unwrap(),
            source: Some(source.parse().unwrap()),
        }
    }

    /// RFC 7450 §5.2.1 with RFC 3376 §5.1: the relay's QRV is the number of
    /// times a join goes out. QRV 3 gives the handshake's Update two
    /// retransmissions, each at a random point of (0, [Unsolicited Report
    /// Interval]) after the one before, carrying the latest Query's nonce, not
    /// labelled keep-alive, and leaving the keep-alive anchored on the
    /// handshake's Update.
    #[test]
    fn a_join_goes_out_qrv_times_within_the_unsolicited_report_interval() {
        let mut m = mgr();
        let key = ssm("232.0.0.1", "10.0.0.1");
        let nonce = drive_to_active_querying(
            &mut m,
            key.clone(),
            Some(relay_observed_gateway()),
            query::fixtures::igmpv3_general_query(3),
        );
        let mut previous = 1200;
        for n in 1..=2 {
            let due = m.next_wakeup_ms().expect("a retransmission is armed");
            assert!(
                due > previous && due < previous + UNSOLICITED_REPORT_INTERVAL_MS,
                "retransmission {n} due at {due}, previous at {previous}"
            );
            m.tick(due - 1).unwrap();
            assert!(drain(&mut m).is_empty(), "retransmission {n} early");
            m.tick(due).unwrap();
            let sent = updates(&drain(&mut m));
            assert_eq!(sent.len(), 1, "retransmission {n}: {sent:?}");
            let (update, keepalive) = &sent[0];
            assert!(!keepalive, "a repeated join is not a keep-alive");
            match update {
                AmtMessage::MembershipUpdate { request_nonce, .. } => {
                    assert_eq!(*request_nonce, nonce)
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(
                report_of(update),
                report::build_current_state_v4([&key]).unwrap()
            );
            previous = due;
        }
        let keepalive_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        assert_eq!(
            m.next_wakeup_ms(),
            Some(1200 + keepalive_ms),
            "QRV - 1 retransmissions, then only the keep-alive"
        );
    }

    /// No count, no repeat: a Query encapsulating no readable General Query,
    /// or one with QRV 0 (which a relay MUST NOT send, RFC 7450 §5.3.3.3) or
    /// QRV 1, leaves the join sent once.
    #[test]
    fn a_join_goes_out_once_without_a_qrv_above_one() {
        let keepalive_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        for general_query in [
            vec![0x11; 12],
            query::fixtures::igmpv3_general_query(0),
            query::fixtures::igmpv3_general_query(1),
        ] {
            let mut m = mgr();
            drive_to_active_querying(
                &mut m,
                ssm("232.0.0.1", "10.0.0.1"),
                Some(relay_observed_gateway()),
                general_query.clone(),
            );
            assert_eq!(
                m.next_wakeup_ms(),
                Some(1200 + keepalive_ms),
                "{general_query:02x?}"
            );
        }
    }

    /// Tick through every timer due within one Unsolicited Report Interval of
    /// `from`, returning the Updates sent.
    fn updates_within_interval(
        m: &mut SubscriptionManager<TestPlatform>,
        from: u64,
    ) -> Vec<(AmtMessage, bool)> {
        let mut sent = Vec::new();
        while let Some(due) = m
            .next_wakeup_ms()
            .filter(|due| *due < from + UNSOLICITED_REPORT_INTERVAL_MS)
        {
            m.tick(due).unwrap();
            sent.extend(updates(&drain(m)));
        }
        sent
    }

    /// A leave is sent once more, without a QRV too, and leaving the last group
    /// does not cancel it.
    #[test]
    fn a_leave_is_retransmitted_once_even_for_the_last_group() {
        let mut m = mgr();
        let key = ssm("232.0.0.1", "10.0.0.1");
        drive_to_active(&mut m, key.clone());
        m.unsubscribe(&key, 1400).unwrap();
        drain(&mut m);
        let due = m.next_wakeup_ms().expect("the leave is owed again");
        assert!(due > 1400 && due < 1400 + UNSOLICITED_REPORT_INTERVAL_MS);
        m.tick(due - 1).unwrap();
        assert!(drain(&mut m).is_empty(), "early");
        m.tick(due).unwrap();
        let sent = updates(&drain(&mut m));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(!sent[0].1, "not a keep-alive");
        assert_eq!(report_of(&sent[0].0), report::build_block_v4(&key).unwrap());
        assert_eq!(m.next_wakeup_ms(), None);
    }

    #[test]
    fn every_left_group_is_retransmitted() {
        let mut m = joined();
        let keys = [ssm("232.0.0.1", "10.0.0.1"), ssm("232.0.0.2", "10.0.0.1")];
        m.subscribe(keys[1].clone(), 1300).unwrap();
        drain(&mut m);
        for key in &keys {
            m.unsubscribe(key, 1400).unwrap();
        }
        drain(&mut m);
        let sent = updates_within_interval(&mut m, 1400);
        let mut reports: Vec<&[u8]> = sent.iter().map(|(u, _)| report_of(u)).collect();
        reports.sort();
        let mut blocks = keys.map(|k| report::build_block_v4(&k).unwrap());
        blocks.sort();
        assert_eq!(reports, blocks);
    }

    #[test]
    fn a_rejoin_drops_the_pending_leave_retransmission() {
        let mut m = joined();
        let key = ssm("232.0.0.1", "10.0.0.1");
        m.unsubscribe(&key, 1400).unwrap();
        m.subscribe(key, 1401).unwrap();
        drain(&mut m);
        assert!(updates_within_interval(&mut m, 1401).is_empty());
    }

    /// Rebuilt when it goes out: an any-source join made meanwhile holds the
    /// group, and a BLOCK would exclude the source from it.
    #[test]
    fn a_leave_retransmission_never_excludes_a_later_any_source_join() {
        let mut m = joined();
        m.unsubscribe(&ssm("232.0.0.1", "10.0.0.1"), 1400).unwrap();
        m.subscribe(asm("232.0.0.1"), 1401).unwrap();
        drain(&mut m);
        assert!(updates_within_interval(&mut m, 1401).is_empty());
    }

    #[cfg(feature = "native")]
    #[test]
    fn an_owed_leave_holds_shutdown_only_without_teardown_support() {
        let key = ssm("232.0.0.1", "10.0.0.1");

        let mut m = joined();
        m.unsubscribe(&key, 1400).unwrap();
        drain(&mut m);
        assert!(!m.leave_holds_shutdown().unwrap());
        assert_eq!(sent_types(&drain(&mut m)), [0x05], "the leave, at once");

        let mut m = mgr();
        drive_to_active_via(&mut m, key.clone(), None);
        m.unsubscribe(&key, 1400).unwrap();
        drain(&mut m);
        assert!(m.leave_holds_shutdown().unwrap());
        assert!(drain(&mut m).is_empty());
    }

    #[test]
    fn shutdown_drops_a_pending_leave_retransmission() {
        let mut m = joined();
        m.unsubscribe(&ssm("232.0.0.1", "10.0.0.1"), 1400).unwrap();
        drain(&mut m);
        m.shutdown(1401).unwrap();
        assert_eq!(sent_types(&drain(&mut m)), [0x07], "only the Teardown");
        assert_eq!(m.next_wakeup_ms(), None);
        m.tick(1400 + UNSOLICITED_REPORT_INTERVAL_MS).unwrap();
        assert!(drain(&mut m).is_empty());
    }

    /// The join retransmission repeats a current-state report, so once every
    /// group has left there is nothing of it to repeat: only the leave's own
    /// retransmission goes out.
    #[test]
    fn no_join_retransmission_once_every_group_has_left() {
        let mut m = mgr();
        let key = ssm("232.0.0.1", "10.0.0.1");
        drive_to_active_querying(
            &mut m,
            key.clone(),
            Some(relay_observed_gateway()),
            query::fixtures::igmpv3_general_query(2),
        );
        m.unsubscribe(&key, 1201).unwrap();
        assert_eq!(updates(&drain(&mut m)).len(), 1, "the leave");
        let sent = updates_within_interval(&mut m, 1201);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(report_of(&sent[0].0), report::build_block_v4(&key).unwrap());
        assert_eq!(m.next_wakeup_ms(), None);
    }

    /// A join while Active is a state change of its own (RFC 3376 §5.1): its
    /// ALLOW goes out at once and is repeated, and the repeat reports every
    /// group the tunnel then carries.
    #[test]
    fn a_join_while_active_is_repeated_with_every_group() {
        let mut m = mgr();
        drive_to_active_querying(
            &mut m,
            ssm("232.0.0.1", "10.0.0.1"),
            Some(relay_observed_gateway()),
            query::fixtures::igmpv3_general_query(2),
        );
        let due = m.next_wakeup_ms().unwrap();
        m.tick(due).unwrap();
        assert_eq!(updates(&drain(&mut m)).len(), 1, "the handshake's repeat");

        let second = ssm("232.0.0.2", "10.0.0.1");
        m.subscribe(second.clone(), 2000).unwrap();
        let allow = updates(&drain(&mut m));
        assert_eq!(allow.len(), 1);
        assert_eq!(
            report_of(&allow[0].0),
            report::build_allow_v4(&second).unwrap()
        );
        let due = m.next_wakeup_ms().unwrap();
        assert!(due > 2000 && due < 2000 + UNSOLICITED_REPORT_INTERVAL_MS);
        m.tick(due).unwrap();
        let repeat = updates(&drain(&mut m));
        assert_eq!(repeat.len(), 1, "{repeat:?}");
        assert!(!repeat[0].1);
        assert_eq!(
            report_of(&repeat[0].0),
            report::build_current_state_v4(m.groups().keys()).unwrap()
        );
        assert_eq!(m.groups().len(), 2);
    }

    /// The current-state report a re-Query draws while Active answers that
    /// Query; RFC 3376 §5.2 does not repeat such reports, so it arms no
    /// retransmission, only the keep-alive from its own send time.
    #[test]
    fn a_refresh_query_while_active_is_not_repeated() {
        let mut m = mgr();
        let nonce = drive_to_active_querying(
            &mut m,
            ssm("232.0.0.1", "10.0.0.1"),
            Some(relay_observed_gateway()),
            query::fixtures::igmpv3_general_query(2),
        );
        let due = m.next_wakeup_ms().unwrap();
        m.tick(due).unwrap();
        drain(&mut m);

        let refresh = AmtMessage::MembershipQuery {
            request_nonce: nonce,
            response_mac: [6, 5, 4, 3, 2, 1],
            query_data: query::fixtures::igmpv3_general_query(2),
            gateway_address: Some(relay_observed_gateway()),
        };
        m.handle_datagram(&refresh.encode(), 5000).unwrap();
        let sent = updates(&drain(&mut m));
        assert_eq!(sent.len(), 1);
        assert!(sent[0].1, "a re-Query's Update is labelled keep-alive");
        let keepalive_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        assert_eq!(m.next_wakeup_ms(), Some(5000 + keepalive_ms));
    }

    /// The delays cover the open interval (0, [Unsolicited Report Interval])
    /// rather than sitting at one point of it: RFC 3376 §5.1 draws each at
    /// random, which is what keeps many gateways' repeats from coinciding.
    #[test]
    fn retransmission_delays_spread_over_the_open_interval() {
        let m = mgr();
        let draws: Vec<u64> = (0..1000)
            .map(|_| m.report_retransmission_delay_ms())
            .collect();
        let (low, high) = (*draws.iter().min().unwrap(), *draws.iter().max().unwrap());
        assert!(
            low >= 1 && high < UNSOLICITED_REPORT_INTERVAL_MS,
            "{low}..={high}"
        );
        assert!(
            low < UNSOLICITED_REPORT_INTERVAL_MS / 10
                && high > UNSOLICITED_REPORT_INTERVAL_MS * 9 / 10,
            "{low}..={high}"
        );
    }

    /// The same over MLDv2, whose QRV sits elsewhere in the Query (RFC 3810
    /// §5.1).
    #[test]
    fn a_join_goes_out_qrv_times_over_mldv2() {
        let cfg = AmtConfig::new("2001:db8::96".parse::<IpAddr>().unwrap(), Some(2268));
        let mut m = SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()));
        let key = ssm("ff3e::1234", "2001:db8::1");
        drive_to_active_querying(
            &mut m,
            key.clone(),
            Some(relay_observed_gateway()),
            query::fixtures::mldv2_general_query(2),
        );
        let due = m.next_wakeup_ms().unwrap();
        assert!(due > 1200 && due < 1200 + UNSOLICITED_REPORT_INTERVAL_MS);
        m.tick(due).unwrap();
        let sent = updates(&drain(&mut m));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(
            report_of(&sent[0].0),
            report::build_current_state_v6([&key]).unwrap()
        );
    }

    #[test]
    fn active_query_emits_refresh_without_duplicate_handshake() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        let request_nonce = drive_to_active(&mut m, key);
        let refreshed_mac = [6, 5, 4, 3, 2, 1];
        let query = AmtMessage::MembershipQuery {
            request_nonce,
            response_mac: refreshed_mac,
            query_data: vec![0x11; 12],
            gateway_address: Some(relay_observed_gateway()),
        };

        m.handle_datagram(&query.encode(), 1300).unwrap();

        assert_eq!(m.state(), GatewayState::Active);
        let events = drain(&mut m);
        assert!(!events
            .iter()
            .any(|event| matches!(event, Event::HandshakeComplete)));
        assert!(
            !events.iter().any(
                |event| matches!(event, Event::Transmit { payload, .. } if payload[0] == 0x07)
            ),
            "a Query from the same endpoint owes no Teardown: {events:?}"
        );
        let update = events
            .iter()
            .find_map(|event| match event {
                Event::Transmit { payload, .. } if payload[0] == 0x05 => {
                    Some(AmtMessage::decode(payload).unwrap())
                }
                _ => None,
            })
            .expect("expected active MembershipUpdate transmit");
        match update {
            AmtMessage::MembershipUpdate {
                request_nonce: nonce,
                response_mac,
                ..
            } => {
                assert_eq!(nonce, request_nonce);
                assert_eq!(response_mac, refreshed_mac);
            }
            _ => panic!("Expected MembershipUpdate"),
        }
    }

    /// RFC 7450 §5.2.3.7.1, Figure 8 [5]-[7]: a Query while Active that
    /// reports a new gateway endpoint gets a Teardown for the tunnel at the
    /// old one -- the nonce, MAC and endpoint of the Query the last Update
    /// answered -- sent to the relay ahead of the Update answering the new
    /// Query, and no second HandshakeComplete. The shutdown Teardown after
    /// that names the new endpoint, where the tunnel now is.
    #[test]
    fn active_query_reporting_a_new_endpoint_tears_down_the_old_one_first() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        let request_nonce = drive_to_active(&mut m, key);
        let moved = GatewayAddress::from(
            "198.51.100.7:40002"
                .parse::<std::net::SocketAddr>()
                .unwrap(),
        );
        let moved_mac = [6, 5, 4, 3, 2, 1];
        let query = AmtMessage::MembershipQuery {
            request_nonce,
            response_mac: moved_mac,
            query_data: vec![0x11; 12],
            gateway_address: Some(moved),
        };

        m.handle_datagram(&query.encode(), 1300).unwrap();

        assert_eq!(m.state(), GatewayState::Active);
        let events = drain(&mut m);
        assert!(!events
            .iter()
            .any(|event| matches!(event, Event::HandshakeComplete)));
        let sent: Vec<AmtMessage> = events
            .iter()
            .filter_map(|event| match event {
                Event::Transmit {
                    dst,
                    port,
                    payload,
                    keepalive,
                } => {
                    assert_eq!(*dst, m.relay_address().unwrap());
                    assert_eq!(*port, m.relay_port());
                    assert_eq!(*keepalive, payload[0] == 0x05, "{payload:?}");
                    Some(AmtMessage::decode(payload).unwrap())
                }
                _ => None,
            })
            .collect();
        assert_eq!(sent.len(), 2, "a Teardown, then the Update: {sent:?}");
        assert_eq!(
            sent[0],
            AmtMessage::Teardown {
                request_nonce,
                response_mac: [0; 6],
                gateway_address: relay_observed_gateway(),
            }
        );
        match &sent[1] {
            AmtMessage::MembershipUpdate { response_mac, .. } => {
                assert_eq!(*response_mac, moved_mac)
            }
            other => panic!("Expected MembershipUpdate, got {other:?}"),
        }

        m.shutdown(1400).unwrap();
        let teardown = drain(&mut m)
            .into_iter()
            .find_map(|event| match event {
                Event::Transmit { payload, .. } if payload[0] == 0x07 => Some(payload),
                _ => None,
            })
            .expect("expected the shutdown Teardown");
        assert_eq!(
            AmtMessage::decode(&teardown).unwrap(),
            AmtMessage::Teardown {
                request_nonce,
                response_mac: moved_mac,
                gateway_address: moved,
            }
        );
    }

    fn synth_v4_udp_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sp: u16,
        dp: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut buf = vec![0x45, 0x00];
        buf.extend_from_slice(&total_len.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0x40, 0, 0x40, 17, 0, 0]);
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(&sp.to_be_bytes());
        buf.extend_from_slice(&dp.to_be_bytes());
        let udp_len = (8 + payload.len()) as u16;
        buf.extend_from_slice(&udp_len.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn multicast_data_emits_data_event_with_demux() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, key);

        let inner = synth_v4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"abcd");
        let data_msg = AmtMessage::MulticastData { ip_packet: inner };
        m.handle_datagram(&data_msg.encode(), 1300).unwrap();

        let events = drain(&mut m);
        let data = events
            .iter()
            .find_map(|ev| match ev {
                Event::Data {
                    src,
                    group,
                    src_port,
                    dst_port,
                    payload,
                } => Some((*src, *group, *src_port, *dst_port, payload.clone())),
                _ => None,
            })
            .expect("expected Event::Data");
        assert_eq!(data.0, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(data.1, "232.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(data.2, 5004);
        assert_eq!(data.3, 5005);
        assert_eq!(data.4, b"abcd");
    }

    #[test]
    fn malformed_inner_warns_not_panics() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, key);

        let data_msg = AmtMessage::MulticastData {
            ip_packet: vec![0x45, 0x00],
        };
        m.handle_datagram(&data_msg.encode(), 1300).unwrap();
        assert_eq!(m.state(), GatewayState::Active);
        let events = drain(&mut m);
        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::Warning(AmtError::MalformedInner))));
        assert!(!events.iter().any(|ev| matches!(ev, Event::Data { .. })));
    }

    #[test]
    fn unsubscribed_multicast_data_dropped_silently() {
        let mut m = mgr();
        let subscribed = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, subscribed);

        // Inner packet for an UNSUBSCRIBED (S,G).
        let inner = synth_v4_udp_packet([10, 0, 0, 2], [232, 0, 0, 99], 5004, 5005, b"junk");
        let data_msg = AmtMessage::MulticastData { ip_packet: inner };
        m.handle_datagram(&data_msg.encode(), 1300).unwrap();

        let events = drain(&mut m);
        assert!(
            !events.iter().any(|ev| matches!(ev, Event::Data { .. })),
            "expected no Data event for unsubscribed (S,G); got: {:?}",
            events
        );
        // Also no Warning — silent drop is the intent.
        assert!(events.is_empty(), "expected zero events; got: {:?}", events);
        assert_eq!(
            m.filter_drops(),
            FilterDrops {
                foreign_group: 1,
                foreign_source: 0
            }
        );
    }

    #[test]
    fn wrong_source_for_subscribed_group_dropped() {
        let mut m = mgr();
        let subscribed = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, subscribed);

        // Right group, WRONG source.
        let inner = synth_v4_udp_packet([10, 0, 0, 99], [232, 0, 0, 1], 5004, 5005, b"x");
        let data_msg = AmtMessage::MulticastData { ip_packet: inner };
        m.handle_datagram(&data_msg.encode(), 1300).unwrap();
        let events = drain(&mut m);
        assert!(!events.iter().any(|ev| matches!(ev, Event::Data { .. })));
        assert_eq!(
            m.filter_drops(),
            FilterDrops {
                foreign_group: 0,
                foreign_source: 1
            }
        );

        // A subscribed (S,G) is delivered and counts nothing.
        let inner = synth_v4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"y");
        let data_msg = AmtMessage::MulticastData { ip_packet: inner };
        m.handle_datagram(&data_msg.encode(), 1400).unwrap();
        assert!(drain(&mut m)
            .iter()
            .any(|ev| matches!(ev, Event::Data { .. })));
        assert_eq!(m.filter_drops().foreign_source, 1);
    }

    #[test]
    fn subscribe_in_active_emits_incremental_allow_update() {
        let mut m = mgr();
        let k1 = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, k1);

        let k2 = GroupKey {
            group: "232.0.0.2".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(k2.clone(), 1400).unwrap();
        assert_eq!(m.state(), GatewayState::Active);
        assert_eq!(m.groups().len(), 2);
        assert_eq!(m.pending_len(), 0);

        let events = drain(&mut m);
        // An incremental ALLOW is an Update sent while Active, but it is NOT a
        // keep-alive — only a current-state Update after the handshake is.
        assert_eq!(keepalive_labels_of_updates(&events), vec![false]);
        let update = events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x05 => Some(payload.clone()),
                _ => None,
            })
            .expect("expected MembershipUpdate transmit");
        // Skip AMT (12B) + IPv4(RA) (24B) to reach the IGMPv3 body.
        let report = &update[12 + 24..];
        assert_eq!(report[0], 0x22, "IGMPv3 report type");
        assert_eq!(
            u16::from_be_bytes([report[6], report[7]]),
            1,
            "single ALLOW record"
        );
        assert_eq!(report[8], 5, "record type = ALLOW_NEW_SOURCES");
    }

    #[test]
    fn unsubscribe_in_active_emits_block_update() {
        let mut m = mgr();
        let k1 = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, k1.clone());

        m.unsubscribe(&k1, 1400).unwrap();
        assert_eq!(m.groups().len(), 0);

        let events = drain(&mut m);
        let update = events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x05 => Some(payload.clone()),
                _ => None,
            })
            .expect("expected MembershipUpdate transmit");
        // Skip AMT (12B) + IPv4(RA) (24B) to reach the IGMPv3 body.
        let report = &update[12 + 24..];
        assert_eq!(report[8], 6, "record type = BLOCK_OLD_SOURCES");
    }

    #[test]
    fn unsubscribe_unknown_key_is_noop() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.99".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        // Not subscribed first; manager in Idle.
        m.unsubscribe(&k, 1000).unwrap();
        let events = drain(&mut m);
        assert!(events.is_empty(), "no events on unsubscribe of unknown key");
    }

    /// The relay's answer to a keep-alive Request: a Query echoing `nonce`
    /// with a MAC of its choosing.
    fn refresh_query(nonce: u32, mac: [u8; 6]) -> Vec<u8> {
        AmtMessage::MembershipQuery {
            request_nonce: nonce,
            response_mac: mac,
            query_data: vec![0x11; 12],
            gateway_address: Some(relay_observed_gateway()),
        }
        .encode()
    }

    /// The AMT message types among `events`' transmits, in order.
    fn sent_types(events: &[Event]) -> Vec<u8> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Transmit { payload, .. } => Some(payload[0]),
                _ => None,
            })
            .collect()
    }

    /// RFC 7450 §5.2.3.5.4-5: when the query timer expires the gateway runs
    /// the membership query procedure again -- it sends a Request, not a bare
    /// Update -- and the Update answering the relay's Query carries THAT
    /// Query's MAC (§5.2.3.6.2). Refreshing with Updates alone reused the
    /// handshake's MAC forever, which a relay rotating its MAC secret
    /// (§5.3.6) refuses within minutes (BLO-51065).
    #[test]
    fn query_timer_sends_a_request_each_period_and_updates_carry_the_newest_mac() {
        let mut m = mgr();
        let mut nonce = drive_to_active(&mut m, ssm("232.0.0.1", "10.0.0.1"));
        let ka_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        let mut t = 1200;
        for period in 1..=5u8 {
            assert_eq!(m.next_wakeup_ms(), Some(t + ka_ms), "period {period}");
            m.tick(t + ka_ms - 1).unwrap();
            assert!(drain(&mut m).is_empty(), "period {period}: early");

            t += ka_ms;
            m.tick(t).unwrap();
            let sent = drain(&mut m);
            assert_eq!(
                sent_types(&sent),
                vec![0x03],
                "period {period}: one Request, no Update"
            );
            let request = match &sent[0] {
                Event::Transmit {
                    payload, keepalive, ..
                } => {
                    assert!(!keepalive, "the Request is not the keep-alive");
                    AmtMessage::decode(payload).unwrap()
                }
                _ => unreachable!(),
            };
            let AmtMessage::Request {
                request_nonce,
                p_flag: false,
            } = request
            else {
                panic!("period {period}: {request:?}");
            };
            assert_ne!(request_nonce, nonce, "period {period}: a new nonce");
            nonce = request_nonce;
            // Nothing more until the relay answers.
            m.tick(t + 1).unwrap();
            assert!(
                drain(&mut m).is_empty(),
                "period {period}: Request repeated"
            );

            let mac = [period; 6];
            t += 40;
            m.handle_datagram(&refresh_query(nonce, mac), t).unwrap();
            let answered = updates(&drain(&mut m));
            assert_eq!(answered.len(), 1, "period {period}");
            let (update, keepalive) = &answered[0];
            assert!(keepalive, "the answering Update is the keep-alive");
            assert!(
                matches!(update, AmtMessage::MembershipUpdate { request_nonce, response_mac, .. }
                    if *request_nonce == nonce && *response_mac == mac),
                "period {period}: Update must carry the newest Query's MAC: {update:?}"
            );
            assert_eq!(m.state(), GatewayState::Active);
        }
    }

    /// A lost Request (or lost Query) is retransmitted unchanged; once those run
    /// out, the query timer starts over with a new one.
    #[test]
    fn an_unanswered_keepalive_request_is_retransmitted_then_replaced() {
        let mut m = mgr();
        drive_to_active(&mut m, ssm("232.0.0.1", "10.0.0.1"));
        let ka_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        let request = |m: &mut SubscriptionManager<TestPlatform>, t: u64| {
            m.tick(t).unwrap();
            match &drain(m)[..] {
                [Event::Transmit { payload, .. }] if payload[0] == 0x03 => payload.clone(),
                other => panic!("{other:?}"),
            }
        };
        let mut t = 1200 + ka_ms;
        let first = request(&mut m, t);
        for _ in 0..m.max_retransmissions() {
            assert_eq!(m.next_wakeup_ms(), Some(t + REQUEST_TIMEOUT_MS));
            m.tick(t + REQUEST_TIMEOUT_MS - 1).unwrap();
            assert!(drain(&mut m).is_empty(), "early");
            t += REQUEST_TIMEOUT_MS;
            assert_eq!(request(&mut m, t), first);
        }
        assert_eq!(m.next_wakeup_ms(), Some(t + ka_ms));
        assert_ne!(request(&mut m, t + ka_ms), first);
        assert_eq!(
            m.state(),
            GatewayState::Active,
            "data keeps flowing meanwhile"
        );
    }

    /// A relay that compares with the latest Request drops a leave sent while
    /// that Request is unanswered. The retransmission is built after the Query,
    /// so it carries the new pair.
    #[test]
    fn a_leave_sent_while_a_request_is_unanswered_is_repeated_with_the_new_pair() {
        let mut m = mgr();
        let key = ssm("232.0.0.1", "10.0.0.1");
        let old = drive_to_active(&mut m, key.clone());
        let t = 1200 + (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        m.tick(t).unwrap();
        let new = match &drain(&mut m)[..] {
            [Event::Transmit { payload, .. }] => match AmtMessage::decode(payload).unwrap() {
                AmtMessage::Request { request_nonce, .. } => request_nonce,
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        assert_ne!(new, old);

        m.unsubscribe(&key, t + 1).unwrap();
        let first = updates(&drain(&mut m));
        assert!(
            matches!(&first[..], [(AmtMessage::MembershipUpdate { request_nonce, .. }, _)]
                if *request_nonce == old),
            "{first:?}"
        );

        m.handle_datagram(&refresh_query(new, [7; 6]), t + 1)
            .unwrap();
        drain(&mut m);
        let repeated = updates_within_interval(&mut m, t + 1);
        assert_eq!(repeated.len(), 1, "{repeated:?}");
        assert!(
            matches!(&repeated[0].0, AmtMessage::MembershipUpdate { request_nonce, response_mac, .. }
                if *request_nonce == new && *response_mac == [7; 6]),
            "{repeated:?}"
        );
        assert_eq!(
            report_of(&repeated[0].0),
            report::build_block_v4(&key).unwrap()
        );
    }

    /// An incremental join's Update carries no fresh MAC, so it must not push
    /// the next Request back; otherwise frequent joins starve the refresh.
    #[test]
    fn an_incremental_update_does_not_delay_the_query_timer() {
        let mut m = mgr();
        drive_to_active(&mut m, ssm("232.0.0.1", "10.0.0.1"));
        let ka_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        m.subscribe(ssm("232.0.0.2", "10.0.0.1"), 1200 + ka_ms - 10)
            .unwrap();
        drain(&mut m);
        m.tick(1200 + ka_ms).unwrap();
        assert!(sent_types(&drain(&mut m)).contains(&0x03));
    }

    fn keepalive_labels_of_updates(events: &[Event]) -> Vec<bool> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Transmit {
                    payload, keepalive, ..
                } if payload[0] == 0x05 => Some(*keepalive),
                _ => None,
            })
            .collect()
    }

    /// The keep-alive witness must be readable off the event itself. This test
    /// deliberately selects Updates by message type and asserts on their
    /// `keepalive` label — it never looks at where `HandshakeComplete` sits in
    /// the queue, so it still holds if the documented drain order changes.
    #[test]
    fn initial_current_state_update_is_not_labelled_keepalive() {
        // Hand-driven handshake: drive_to_active() swallows the final drain,
        // and that drain is exactly what this test needs to inspect.
        let mut m = mgr();
        m.subscribe(
            GroupKey {
                group: "232.0.0.1".parse().unwrap(),
                source: Some("10.0.0.1".parse().unwrap()),
            },
            1000,
        )
        .unwrap();
        let initial = drain(&mut m);
        let advert = AmtMessage::RelayAdvertisement {
            nonce: discovery_nonce_from(&initial),
            relay_address: "192.0.2.96".parse::<IpAddr>().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        let req_nonce = drain(&mut m)
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x03 => {
                    Some(u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]))
                }
                _ => None,
            })
            .unwrap();
        let query = AmtMessage::MembershipQuery {
            request_nonce: req_nonce,
            response_mac: [0; 6],
            query_data: vec![0x11; 12],
            gateway_address: None,
        };
        m.handle_datagram(&query.encode(), 1200).unwrap();

        // Every Membership Update (0x05) emitted by the handshake — wherever it
        // landed relative to HandshakeComplete — is the initial current-state
        // Update and must not be counted as a keep-alive.
        assert_eq!(
            keepalive_labels_of_updates(&drain(&mut m)),
            vec![false],
            "initial Update, not a keep-alive"
        );

        // The Update answering the query timer's Request is.
        let ka_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        m.tick(1200 + ka_ms + 1).unwrap();
        let sent = drain(&mut m);
        assert_eq!(keepalive_labels_of_updates(&sent), Vec::<bool>::new());
        let Some(Event::Transmit { payload, .. }) = sent.first() else {
            panic!("Expected a Request transmit, got {sent:?}");
        };
        let AmtMessage::Request { request_nonce, .. } = AmtMessage::decode(payload).unwrap() else {
            panic!("Expected a Request");
        };
        m.handle_datagram(&refresh_query(request_nonce, [7; 6]), 1200 + ka_ms + 50)
            .unwrap();
        assert_eq!(
            keepalive_labels_of_updates(&drain(&mut m)),
            vec![true],
            "the refresh Update is a keep-alive"
        );
    }

    #[test]
    fn next_wakeup_ms_returns_keepalive_deadline_in_active() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, k);
        // After drive_to_active the handshake Query arrived at 1200, which
        // starts the query timer: next_wakeup_ms = 1200 + 60s.
        let ka_ms = (AmtConfig::DEFAULT_KEEPALIVE_SECS as u64) * 1000;
        assert_eq!(m.next_wakeup_ms(), Some(1200 + ka_ms));
    }

    #[test]
    fn next_wakeup_ms_idle_returns_none() {
        let m = mgr();
        assert_eq!(m.next_wakeup_ms(), None);
    }

    #[test]
    fn next_wakeup_ms_discovering_returns_timeout_deadline() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(k, 1000).unwrap();
        let _ = drain(&mut m);
        assert_eq!(m.next_wakeup_ms(), Some(1000 + DISCOVERY_TIMEOUT_MS));
    }

    #[test]
    fn tick_no_keepalive_before_interval() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, k);
        let _ = drain(&mut m);
        m.tick(1200 + 1_000).unwrap();
        assert!(drain(&mut m).is_empty(), "no events before interval");
    }

    #[test]
    fn tick_retries_discovery_then_gives_up() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(k, 1000).unwrap();
        let _ = drain(&mut m); // consume initial Discovery

        // 3 retries (default MAX_DISCOVERY_RETRIES).
        let mut t = 1000 + DISCOVERY_TIMEOUT_MS + 1;
        for _ in 0..MAX_DISCOVERY_RETRIES {
            m.tick(t).unwrap();
            let events = drain(&mut m);
            assert!(events.iter().any(|ev| matches!(ev,
                Event::Transmit { payload, .. } if payload[0] == 0x01)));
            t += DISCOVERY_TIMEOUT_MS + 1;
        }

        // One more tick: should give up.
        m.tick(t).unwrap();
        let events = drain(&mut m);
        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::Warning(AmtError::DiscoveryFailed))));
        assert_eq!(
            m.state(),
            GatewayState::Idle,
            "manager parks in Idle on give-up"
        );
    }

    fn request_nonce_from(events: &[Event]) -> u32 {
        events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x03 => {
                    Some(u32::from_be_bytes([
                        payload[4], payload[5], payload[6], payload[7],
                    ]))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no Request transmit in events: {events:?}"))
    }

    fn advertisement(nonce: u32, relay: &str) -> Vec<u8> {
        AmtMessage::RelayAdvertisement {
            nonce,
            relay_address: relay.parse().unwrap(),
        }
        .encode()
    }

    /// RFC 7450 §5.2.3.5.3. A Request nobody answers -- lost on the way out,
    /// or its Query lost on the way back -- restarts relay discovery at the
    /// configured Relay Discovery Address instead of parking the manager in
    /// Idle with the queued subscription never announced. The relay's answer
    /// to the abandoned Request, arriving late, carries the abandoned nonce and
    /// is not taken for the new handshake's.
    #[test]
    fn unanswered_request_restarts_relay_discovery_at_the_configured_address() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key.clone(), 1000).unwrap();
        let disc = discovery_nonce_from(&drain(&mut m));
        // Advertise a relay other than the configured address, so the restart
        // is seen to go back to the configured one.
        m.handle_datagram(&advertisement(disc, "198.51.100.200"), 1100)
            .unwrap();
        let abandoned = request_nonce_from(&drain(&mut m));
        assert_eq!(m.relay_address(), Some("198.51.100.200".parse().unwrap()));

        m.tick(1100 + REQUEST_TIMEOUT_MS).unwrap();
        let restart = drain(&mut m);
        assert!(
            !restart
                .iter()
                .any(|ev| matches!(ev, Event::Warning(AmtError::QueryFailed))),
            "{restart:?}"
        );
        let to = restart
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit {
                    dst,
                    port,
                    payload,
                    keepalive,
                } if payload[0] == 0x01 => {
                    assert!(!keepalive, "Discovery is not a keep-alive");
                    Some(std::net::SocketAddr::new(*dst, *port))
                }
                _ => None,
            })
            .expect("an unanswered Request restarts relay discovery");
        assert_eq!(
            to,
            "192.0.2.96:2268".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(m.state(), GatewayState::Discovering);
        let disc = discovery_nonce_from(&restart);

        let late = |nonce| AmtMessage::MembershipQuery {
            request_nonce: nonce,
            response_mac: [0; 6],
            query_data: vec![0x11; 12],
            gateway_address: Some(relay_observed_gateway()),
        };
        m.handle_datagram(&late(abandoned).encode(), 6150).unwrap();
        assert!(
            drain(&mut m)
                .iter()
                .all(|ev| !matches!(ev, Event::Transmit { .. })),
            "a late Query for the abandoned Request is ignored while discovering"
        );
        assert_eq!(m.state(), GatewayState::Discovering);

        m.handle_datagram(&advertisement(disc, "192.0.2.96"), 6200)
            .unwrap();
        let fresh = request_nonce_from(&drain(&mut m));
        assert_ne!(fresh, abandoned, "the new handshake mints a new nonce");
        m.handle_datagram(&late(abandoned).encode(), 6250).unwrap();
        let events = drain(&mut m);
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, Event::Warning(AmtError::InvalidNonce))),
            "{events:?}"
        );
        assert_eq!(m.state(), GatewayState::Requesting);

        m.handle_datagram(&late(fresh).encode(), 6300).unwrap();
        let events = drain(&mut m);
        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::Transmit { payload, .. } if payload[0] == 0x05)));
        assert!(events
            .iter()
            .any(|ev| matches!(ev, Event::HandshakeComplete)));
        assert!(
            m.groups().contains_key(&key),
            "the queued group is announced"
        );
    }

    /// The restarts are bounded: after MAX_DISCOVERY_RESTARTS unanswered
    /// Requests, the next one gives up with QueryFailed and parks the manager in
    /// Idle, as an unanswered Discovery does after its own retries. Each
    /// Discovery IS answered here, so the Advertisement must not reset the
    /// budget, or this would loop forever.
    #[test]
    fn unanswered_requests_give_up_after_the_restart_budget() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key, 1000).unwrap();
        let mut disc = discovery_nonce_from(&drain(&mut m));
        let mut t = 1000;
        for restart in 0..=MAX_DISCOVERY_RESTARTS {
            t += 100;
            m.handle_datagram(&advertisement(disc, "192.0.2.96"), t)
                .unwrap();
            request_nonce_from(&drain(&mut m));
            t += REQUEST_TIMEOUT_MS;
            m.tick(t).unwrap();
            let events = drain(&mut m);
            let gave_up = events
                .iter()
                .any(|ev| matches!(ev, Event::Warning(AmtError::QueryFailed)));
            if restart < MAX_DISCOVERY_RESTARTS {
                assert!(!gave_up, "restart {restart}: {events:?}");
                disc = discovery_nonce_from(&events);
            } else {
                assert!(gave_up, "{events:?}");
                assert!(
                    events
                        .iter()
                        .all(|ev| !matches!(ev, Event::Transmit { .. })),
                    "{events:?}"
                );
                assert_eq!(m.state(), GatewayState::Idle);
                assert_eq!(m.next_wakeup_ms(), None, "nothing left armed");
            }
        }
    }

    /// Giving up on Discovery mid-restart clears the restart count too, so the
    /// next subscribe starts with the whole budget rather than what the failed
    /// attempt left over.
    #[test]
    fn discovery_failure_during_a_restart_resets_the_restart_budget() {
        let mut m = mgr();
        let key = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        m.subscribe(key.clone(), 1000).unwrap();
        let disc = discovery_nonce_from(&drain(&mut m));
        m.handle_datagram(&advertisement(disc, "192.0.2.96"), 1100)
            .unwrap();
        drain(&mut m);
        let mut t = 1100 + REQUEST_TIMEOUT_MS;
        m.tick(t).unwrap();
        discovery_nonce_from(&drain(&mut m));
        // The restarted Discovery goes unanswered through all its retries.
        for _ in 0..=MAX_DISCOVERY_RETRIES {
            t += DISCOVERY_TIMEOUT_MS;
            m.tick(t).unwrap();
        }
        assert!(drain(&mut m)
            .iter()
            .any(|ev| matches!(ev, Event::Warning(AmtError::DiscoveryFailed))));
        assert_eq!(m.state(), GatewayState::Idle);

        m.subscribe(key, t).unwrap();
        let mut disc = discovery_nonce_from(&drain(&mut m));
        for restart in 0..MAX_DISCOVERY_RESTARTS {
            t += 100;
            m.handle_datagram(&advertisement(disc, "192.0.2.96"), t)
                .unwrap();
            drain(&mut m);
            t += REQUEST_TIMEOUT_MS;
            m.tick(t).unwrap();
            let events = drain(&mut m);
            assert!(
                !events
                    .iter()
                    .any(|ev| matches!(ev, Event::Warning(AmtError::QueryFailed))),
                "restart {restart}: {events:?}"
            );
            disc = discovery_nonce_from(&events);
        }
    }

    #[test]
    fn shutdown_emits_teardown_from_active() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        let request_nonce = drive_to_active(&mut m, k);
        let _ = drain(&mut m);

        m.shutdown(1500).unwrap();
        assert_eq!(m.state(), GatewayState::Closed);
        let events = drain(&mut m);
        let teardown = events
            .iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x07 => Some(payload.clone()),
                _ => None,
            })
            .expect("expected Teardown transmit");
        // RFC 7450 §5.1.7: the full 30-byte layout, echoing the Query.
        assert_eq!(teardown.len(), 30, "Teardown is 30 bytes");
        assert_eq!(
            AmtMessage::decode(&teardown).unwrap(),
            AmtMessage::Teardown {
                request_nonce,
                response_mac: [0; 6],
                gateway_address: relay_observed_gateway(),
            }
        );
    }

    /// A relay whose Queries never set the G flag does not support Teardown
    /// (RFC 7450 §5.1.4.5), and could not authenticate one without the
    /// Gateway Address fields (§5.3.3.5). Shutdown sends nothing and still
    /// closes, so the runtime's select loop can exit.
    #[test]
    fn shutdown_against_relay_without_teardown_support_closes_without_wire_traffic() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active_via(&mut m, k, None);
        let _ = drain(&mut m);

        m.shutdown(1500).unwrap();
        assert!(m.is_closed());
        let events = drain(&mut m);
        assert!(
            !events.iter().any(|ev| matches!(ev, Event::Transmit { .. })),
            "{events:?}"
        );
        assert!(matches!(
            m.subscribe(
                GroupKey {
                    group: "232.0.0.2".parse().unwrap(),
                    source: Some("10.0.0.1".parse().unwrap()),
                },
                1600,
            ),
            Err(AmtError::ShutdownInProgress)
        ));
    }

    /// With `force_teardown` the same relay still gets a Teardown, naming the
    /// all-zero endpoint, as non-compliant gateways send (BLO-46706).
    #[test]
    fn forced_shutdown_against_relay_without_teardown_support_sends_teardown() {
        let mut cfg = AmtConfig::new("192.0.2.96".parse::<IpAddr>().unwrap(), Some(2268));
        cfg.force_teardown = true;
        let mut m = SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()));
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        let request_nonce = drive_to_active_via(&mut m, k, None);
        let _ = drain(&mut m);

        m.shutdown(1500).unwrap();
        let teardown = drain(&mut m)
            .into_iter()
            .find_map(|ev| match ev {
                Event::Transmit { payload, .. } if payload[0] == 0x07 => Some(payload),
                _ => None,
            })
            .expect("expected Teardown transmit");
        assert_eq!(
            AmtMessage::decode(&teardown).unwrap(),
            AmtMessage::Teardown {
                request_nonce,
                response_mac: [0; 6],
                gateway_address: GatewayAddress {
                    port: 0,
                    address: std::net::Ipv6Addr::UNSPECIFIED,
                },
            }
        );
    }

    #[test]
    fn shutdown_in_idle_is_noop() {
        let mut m = mgr();
        m.shutdown(1500).unwrap();
        assert!(drain(&mut m).is_empty());
    }

    #[test]
    fn subscribe_after_shutdown_rejected_real() {
        let mut m = mgr();
        let k = GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        };
        drive_to_active(&mut m, k.clone());
        drain(&mut m);
        m.shutdown(1500).unwrap();
        let err = m.subscribe(k, 1600).unwrap_err();
        assert_eq!(err, AmtError::ShutdownInProgress);
    }

    // ---- BLO-21993 PR1b: handshake schedule and advertised-address routing ----

    fn key1() -> GroupKey {
        GroupKey {
            group: "232.0.0.1".parse().unwrap(),
            source: Some("10.0.0.1".parse().unwrap()),
        }
    }

    fn mgr_with(f: impl FnOnce(&mut AmtConfig)) -> SubscriptionManager<TestPlatform> {
        let mut cfg = AmtConfig::new("192.0.2.96".parse::<IpAddr>().unwrap(), Some(2268));
        f(&mut cfg);
        SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()))
    }

    /// Subscribe, answer the Discovery with `advertised`, return the events.
    fn advertise(m: &mut SubscriptionManager<TestPlatform>, advertised: &str) -> Vec<Event> {
        m.subscribe(key1(), 1000).unwrap();
        let nonce = discovery_nonce_from(&drain(m));
        let advert = AmtMessage::RelayAdvertisement {
            nonce,
            relay_address: advertised.parse().unwrap(),
        };
        m.handle_datagram(&advert.encode(), 1100).unwrap();
        drain(m)
    }

    fn request_dst(events: &[Event]) -> Option<IpAddr> {
        events.iter().find_map(|ev| match ev {
            Event::Transmit { dst, payload, .. } if payload[0] == 0x03 => Some(*dst),
            _ => None,
        })
    }

    #[test]
    fn default_adopts_the_advertised_address() {
        let mut m = mgr();
        let ev = advertise(&mut m, "192.0.2.200");
        assert_eq!(request_dst(&ev), Some("192.0.2.200".parse().unwrap()));
    }

    #[test]
    fn d1_ignores_the_advertised_address() {
        let mut m = mgr_with(|c| c.advertised_address = AdvertisedAddress::Ignore);
        let ev = advertise(&mut m, "192.0.2.200");
        assert_eq!(request_dst(&ev), Some("192.0.2.96".parse().unwrap()));
        assert_eq!(m.relay_address(), Some("192.0.2.96".parse().unwrap()));
    }

    #[test]
    fn d0_routes_to_a_valid_advertised_address() {
        let mut m = mgr_with(|c| {
            c.advertised_address = AdvertisedAddress::Validate(AddressPredicate::new(|_| true))
        });
        let ev = advertise(&mut m, "192.0.2.200");
        assert_eq!(request_dst(&ev), Some("192.0.2.200".parse().unwrap()));
    }

    /// The TS `advertisedRequestAddress` rejections: not a unicast literal of
    /// the relay's family, or refused by the caller's policy.
    #[test]
    fn d0_rejects_what_ts_advertised_request_address_rejects() {
        for (relay, advertised, allow) in [
            ("192.0.2.96", "224.0.0.1", true),
            ("192.0.2.96", "240.0.0.1", true),
            ("192.0.2.96", "0.1.2.3", true),
            ("192.0.2.96", "2001:db8::1", true),
            ("192.0.2.96", "192.0.2.200", false),
            ("2001:db8::96", "ff02::1", true),
            ("2001:db8::96", "::", true),
            ("2001:db8::96", "192.0.2.1", true),
            ("2001:db8::96", "2001:db8::200", false),
        ] {
            let mut m = {
                let cfg = AmtConfig::new(relay.parse().unwrap(), Some(2268));
                let mut cfg = cfg;
                cfg.advertised_address =
                    AdvertisedAddress::Validate(AddressPredicate::new(move |_| allow));
                SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()))
            };
            m.subscribe(
                if relay.contains(':') {
                    GroupKey {
                        group: "ff3e::1".parse().unwrap(),
                        source: Some("2001:db8::1".parse().unwrap()),
                    }
                } else {
                    key1()
                },
                1000,
            )
            .unwrap();
            let nonce = discovery_nonce_from(&drain(&mut m));
            let advert = AmtMessage::RelayAdvertisement {
                nonce,
                relay_address: advertised.parse().unwrap(),
            };
            m.handle_datagram(&advert.encode(), 1100).unwrap();
            let ev = drain(&mut m);
            assert_eq!(
                request_dst(&ev),
                None,
                "{relay} <- {advertised}: no Request"
            );
            assert!(
                ev.iter()
                    .any(|e| matches!(e, Event::Warning(AmtError::DiscoveryFailed))),
                "{relay} <- {advertised}: candidate fails"
            );
            assert_eq!(m.state(), GatewayState::Idle);
            assert_eq!(m.relay_address(), Some(relay.parse().unwrap()));
        }
    }

    #[test]
    fn transmissions_knob_bounds_discovery_sends() {
        let mut m = mgr_with(|c| c.handshake_transmissions = 2);
        m.subscribe(key1(), 1000).unwrap();
        let mut sent = sent_types(&drain(&mut m)).len();
        let mut t = 1000;
        let mut failed = false;
        for _ in 0..6 {
            t += DISCOVERY_TIMEOUT_MS;
            m.tick(t).unwrap();
            let ev = drain(&mut m);
            sent += sent_types(&ev).len();
            failed |= ev
                .iter()
                .any(|e| matches!(e, Event::Warning(AmtError::DiscoveryFailed)));
            if failed {
                break;
            }
        }
        assert_eq!((sent, failed), (2, true));
    }

    #[test]
    fn rfc7450_retransmits_the_saved_discovery_and_request() {
        let mut m = mgr_with(|c| {
            c.rfc7450_retransmit = true;
            c.handshake_transmissions = 2;
        });
        let sent = |m: &mut SubscriptionManager<TestPlatform>| -> Vec<Vec<u8>> {
            drain(m)
                .into_iter()
                .filter_map(|ev| match ev {
                    Event::Transmit { payload, .. } => Some(payload),
                    _ => None,
                })
                .collect()
        };
        m.subscribe(key1(), 0).unwrap();
        let discovery = sent(&mut m);
        let mut t = m.next_wakeup_ms().unwrap();
        m.tick(t).unwrap();
        assert_eq!(sent(&mut m), discovery, "same bytes, same nonce");

        // A late Advertisement still matches; the Request is resent likewise.
        let nonce = u32::from_be_bytes(discovery[0][4..8].try_into().unwrap());
        let advertisement = AmtMessage::RelayAdvertisement {
            nonce,
            relay_address: "192.0.2.200".parse().unwrap(),
        };
        m.handle_datagram(&advertisement.encode(), t).unwrap();
        let request = sent(&mut m);
        assert_eq!(request.len(), 1);
        t = m.next_wakeup_ms().unwrap();
        m.tick(t).unwrap();
        assert_eq!(sent(&mut m), request);

        // Retransmissions spent: the manager gives up without rediscovering.
        t = m.next_wakeup_ms().unwrap();
        m.tick(t).unwrap();
        let events = drain(&mut m);
        assert!(
            matches!(events[..], [Event::Warning(AmtError::QueryFailed)]),
            "{events:?}"
        );
        assert_eq!(m.state(), GatewayState::Idle);
        assert_eq!(m.next_wakeup_ms(), None);

        // The next attempt asks the configured address, not the advertised one.
        m.subscribe(key1(), t).unwrap();
        match &drain(&mut m)[..] {
            [Event::Transmit { dst, .. }] => assert_eq!(dst.to_string(), "192.0.2.96"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rfc7450_timeouts_are_jittered_and_grow() {
        let mut m = mgr_with(|c| {
            c.rfc7450_retransmit = true;
            c.handshake_transmissions = 8;
        });
        m.subscribe(key1(), 0).unwrap();
        drain(&mut m);
        let mut t = 0;
        for retries in 0..7u32 {
            let due = m.next_wakeup_ms().unwrap();
            let ceiling = (1_000u64 << retries).min(120_000);
            assert!(
                due - t >= 1_000 && due - t <= ceiling,
                "retry {retries}: {} not in [1000, {ceiling}]",
                due - t
            );
            t = due;
            m.tick(t).unwrap();
            assert_eq!(sent_types(&drain(&mut m)), vec![0x01]);
        }
    }

    // ---- inner fragment reassembly (RFC 791, RFC 8200 §4.5, RFC 5722) ----

    /// A UDP datagram (header + payload) to port 5005.
    fn udp(payload: &[u8]) -> Vec<u8> {
        let mut d = vec![0x13, 0x8C, 0x13, 0x8D];
        d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(payload);
        d
    }

    fn udp_summed(payload: &[u8], checksum: u16) -> Vec<u8> {
        let mut d = udp(payload);
        d[6..8].copy_from_slice(&checksum.to_be_bytes());
        d
    }

    /// Checksums of `udp(&body())`, computed outside this crate.
    const SUM4: u16 = 0x4a2d;
    const SUM6: u16 = 0xfd02;

    /// One IPv4 fragment of `whole[from..to]`, 10.0.0.1 -> 232.0.0.1.
    fn frag4(id: u16, whole: &[u8], from: usize, to: usize) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&((20 + to - from) as u16).to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        let more = if to < whole.len() { 0x2000 } else { 0 };
        p.extend_from_slice(&(more | (from / 8) as u16).to_be_bytes());
        p.extend_from_slice(&[64, 17, 0, 0, 10, 0, 0, 1, 232, 0, 0, 1]);
        p.extend_from_slice(&whole[from..to]);
        p
    }

    /// One IPv6 fragment of `whole[from..to]`, 2001:db8::1 -> ff3e::1234.
    fn frag6(id: u32, whole: &[u8], from: usize, to: usize) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&((8 + to - from) as u16).to_be_bytes());
        p.extend_from_slice(&[44, 64]);
        for a in ["2001:db8::1", "ff3e::1234"] {
            p.extend_from_slice(&a.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        // Only the offset-0 fragment's Next Header counts.
        p.extend_from_slice(&[if from == 0 { 17 } else { 59 }, 0]);
        let more = u16::from(to < whole.len());
        p.extend_from_slice(&(from as u16 | more).to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&whole[from..to]);
        p
    }

    fn feed(
        m: &mut SubscriptionManager<TestPlatform>,
        ip_packet: Vec<u8>,
        now: u64,
    ) -> Vec<Vec<u8>> {
        let msg = AmtMessage::MulticastData { ip_packet };
        m.handle_datagram(&msg.encode(), now).unwrap();
        drain(m)
            .into_iter()
            .filter_map(|ev| match ev {
                Event::Data { payload, .. } => Some(payload),
                _ => None,
            })
            .collect()
    }

    fn joined() -> SubscriptionManager<TestPlatform> {
        let mut m = mgr();
        drive_to_active(&mut m, ssm("232.0.0.1", "10.0.0.1"));
        m
    }

    fn joined6() -> SubscriptionManager<TestPlatform> {
        let cfg = AmtConfig::new("2001:db8::96".parse::<IpAddr>().unwrap(), Some(2268));
        let mut m = SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()));
        drive_to_active_querying(
            &mut m,
            ssm("ff3e::1234", "2001:db8::1"),
            Some(relay_observed_gateway()),
            query::fixtures::mldv2_general_query(2),
        );
        m
    }

    fn body() -> Vec<u8> {
        (0..100u8).collect()
    }

    #[test]
    fn ipv4_fragments_reassemble_in_any_order_and_ignore_duplicates() {
        let whole = udp(&body());
        let mut m = joined();
        assert!(feed(&mut m, frag4(1, &whole, 0, 40), 1300).is_empty());
        assert!(feed(&mut m, frag4(1, &whole, 0, 40), 1301).is_empty());
        assert!(feed(&mut m, frag4(1, &whole, 80, whole.len()), 1302).is_empty());
        assert_eq!(feed(&mut m, frag4(1, &whole, 40, 80), 1303), vec![body()]);
    }

    #[test]
    fn ipv6_fragments_reassemble_and_an_atomic_fragment_is_delivered_alone() {
        let whole = udp_summed(&body(), SUM6);
        let mut m = joined6();
        assert!(feed(&mut m, frag6(7, &whole, 48, whole.len()), 1300).is_empty());
        assert_eq!(feed(&mut m, frag6(7, &whole, 0, 48), 1301), vec![body()]);
        assert_eq!(
            feed(&mut m, frag6(8, &whole, 0, whole.len()), 1302),
            vec![body()]
        );
    }

    #[test]
    fn a_reassembled_datagram_must_pass_its_checksum() {
        let whole = udp_summed(&body(), SUM4);
        let other = udp_summed(&[0xAA; 100], SUM4);
        let mut m = joined();
        feed(&mut m, frag4(1, &whole, 0, 40), 1300);
        assert_eq!(
            feed(&mut m, frag4(1, &whole, 40, whole.len()), 1301),
            vec![body()]
        );
        // Two datagrams spliced under one reused ID.
        feed(&mut m, frag4(2, &whole, 0, 40), 1302);
        assert!(feed(&mut m, frag4(2, &other, 40, other.len()), 1303).is_empty());
        // Odd length: the last byte is padded.
        let odd = udp_summed(&body()[..99], 0x4a92);
        feed(&mut m, frag4(3, &odd, 0, 40), 1304);
        assert_eq!(
            feed(&mut m, frag4(3, &odd, 40, odd.len()), 1305),
            vec![body()[..99].to_vec()]
        );
        assert_eq!(m.reassembly_stats().bad_checksum, 1);
    }

    #[test]
    fn a_reassembled_ipv6_datagram_requires_a_checksum() {
        let whole = udp(&body());
        let mut m = joined6();
        feed(&mut m, frag6(7, &whole, 0, 48), 1300);
        assert!(feed(&mut m, frag6(7, &whole, 48, whole.len()), 1301).is_empty());
        assert_eq!(m.reassembly_stats().bad_checksum, 1);
    }

    #[test]
    fn reassembly_discards_are_counted() {
        let whole = udp(&body());
        let mut m = joined();
        // Overlap: the held fragment and the new one.
        feed(&mut m, frag4(1, &whole, 0, 40), 1300);
        feed(&mut m, frag4(1, &whole, 32, 80), 1301);
        // Expiry, noticed when the next fragment arrives.
        feed(&mut m, frag4(2, &whole, 0, 40), 1302);
        feed(&mut m, frag4(3, &whole, 0, 40), 4000);
        feed(&mut m, frag4(3, &whole, 40, whole.len()), 4001);
        assert_eq!(
            m.reassembly_stats(),
            ReassemblyStats {
                fragments_received: 5,
                datagrams_reassembled: 1,
                reassemblies_timed_out: 1,
                fragments_dropped: 2,
                bad_checksum: 0,
            }
        );
    }

    #[test]
    fn a_lone_later_fragment_is_never_read_as_udp() {
        // Its first bytes look like a whole UDP header.
        let inner = udp(b"spoof");
        let mut whole = vec![0u8; 40];
        whole.extend_from_slice(&inner);
        let mut m = joined();
        assert!(feed(&mut m, frag4(1, &whole, 40, whole.len()), 1300).is_empty());
    }

    #[test]
    fn an_overlapping_fragment_discards_the_datagram() {
        let whole = udp(&body());
        let mut m = joined();
        feed(&mut m, frag4(1, &whole, 0, 40), 1300);
        feed(&mut m, frag4(1, &whole, 32, 80), 1301);
        assert!(feed(&mut m, frag4(1, &whole, 40, whole.len()), 1302).is_empty());
    }

    #[test]
    fn an_incomplete_datagram_expires() {
        let whole = udp(&body());
        let mut m = joined();
        feed(&mut m, frag4(1, &whole, 0, 40), 1300);
        assert!(feed(&mut m, frag4(1, &whole, 40, whole.len()), 3300).is_empty());
    }

    #[test]
    fn the_oldest_of_too_many_reassemblies_is_evicted() {
        let whole = udp(&body());
        let mut m = joined();
        for id in 0..65 {
            feed(&mut m, frag4(id, &whole, 0, 40), 1300);
        }
        assert_eq!(
            feed(&mut m, frag4(1, &whole, 40, whole.len()), 1301),
            vec![body()]
        );
        assert!(feed(&mut m, frag4(0, &whole, 40, whole.len()), 1302).is_empty());
    }

    #[test]
    fn fragment_bounds_drop_the_datagram() {
        let whole = udp(&[0; 1000]);
        let mut m = joined();
        // More than 64 fragments.
        for i in 0..65 {
            feed(&mut m, frag4(1, &whole, i * 8, i * 8 + 8), 1300);
        }
        assert!(feed(&mut m, frag4(1, &whole, 520, whole.len()), 1301).is_empty());
        // A misaligned non-last fragment.
        feed(&mut m, frag4(2, &whole, 0, 40), 1302);
        feed(&mut m, frag4(2, &whole, 40, 44), 1303);
        assert!(feed(&mut m, frag4(2, &whole, 40, whole.len()), 1304).is_empty());
    }

    // ---- any-source and source-specific joins on one group ----

    /// The (type, group, sources) records of the IGMPv3 report in an Update.
    fn records(update: &AmtMessage) -> Vec<(u8, [u8; 4], Vec<[u8; 4]>)> {
        let r = &report_of(update)[24..];
        let mut at = 8;
        (0..u16::from_be_bytes([r[6], r[7]]))
            .map(|_| {
                let n = u16::from_be_bytes([r[at + 2], r[at + 3]]) as usize;
                let word = |i: usize| <[u8; 4]>::try_from(&r[i..i + 4]).unwrap();
                let rec = (
                    r[at],
                    word(at + 4),
                    (0..n).map(|s| word(at + 8 + s * 4)).collect(),
                );
                at += 8 + n * 4;
                rec
            })
            .collect()
    }

    fn asm(group: &str) -> GroupKey {
        GroupKey {
            group: group.parse().unwrap(),
            source: None,
        }
    }

    const G: [u8; 4] = [232, 0, 0, 1];
    const S1: [u8; 4] = [10, 0, 0, 1];
    const S2: [u8; 4] = [10, 0, 0, 2];

    #[test]
    fn leaving_the_any_source_join_keeps_the_source_joins() {
        let mut m = joined();
        m.subscribe(ssm("232.0.0.1", "10.0.0.2"), 1300).unwrap();
        m.subscribe(asm("232.0.0.1"), 1301).unwrap();
        drain(&mut m);
        m.unsubscribe(&asm("232.0.0.1"), 1400).unwrap();
        let sent = updates(&drain(&mut m));
        assert_eq!(records(&sent[0].0), vec![(3, G, vec![S1, S2])]);
    }

    #[test]
    fn leaving_a_source_under_an_any_source_join_sends_nothing() {
        let mut m = joined();
        m.subscribe(asm("232.0.0.1"), 1300).unwrap();
        drain(&mut m);
        m.unsubscribe(&ssm("232.0.0.1", "10.0.0.1"), 1400).unwrap();
        assert!(updates(&drain(&mut m)).is_empty());
    }

    #[test]
    fn leaving_the_any_source_join_over_mldv2_keeps_the_source_join() {
        let cfg = AmtConfig::new("2001:db8::96".parse::<IpAddr>().unwrap(), Some(2268));
        let mut m = SubscriptionManager::new(cfg, Arc::new(TestPlatform::new()));
        drive_to_active_querying(
            &mut m,
            ssm("ff3e::1234", "2001:db8::1"),
            Some(relay_observed_gateway()),
            query::fixtures::mldv2_general_query(2),
        );
        m.subscribe(asm("ff3e::1234"), 1300).unwrap();
        drain(&mut m);
        m.unsubscribe(&asm("ff3e::1234"), 1400).unwrap();
        let sent = updates(&drain(&mut m));
        // IPv6 (40) + Hop-by-Hop (8), then the MLDv2 report's one record.
        let record = &report_of(&sent[0].0)[48 + 8..];
        assert_eq!(
            (record[0], record[3]),
            (3, 1),
            "CHANGE_TO_INCLUDE, 1 source"
        );
        assert_eq!(
            record[20..36],
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
    }

    #[test]
    fn current_state_report_has_one_record_per_group() {
        let v4 = |k: &[GroupKey]| {
            let report = crate::subscription::report::build_current_state_v4(k.iter()).unwrap();
            records(&AmtMessage::MembershipUpdate {
                request_nonce: 0,
                response_mac: [0; 6],
                report_data: report,
            })
        };
        let two = [ssm("232.0.0.1", "10.0.0.2"), ssm("232.0.0.1", "10.0.0.1")];
        assert_eq!(v4(&two), vec![(1, G, vec![S1, S2])]);
        let mixed = [ssm("232.0.0.1", "10.0.0.1"), asm("232.0.0.1")];
        assert_eq!(v4(&mixed), vec![(2, G, vec![])]);
    }

    // ---- Silence watch (go-amt#262): a dead relay is noticed within seconds ----

    fn live_flow() -> SubscriptionManager<TestPlatform> {
        let mut m = mgr();
        drive_to_active(&mut m, ssm("232.0.0.1", "10.0.0.1"));
        m
    }

    fn feed_data(m: &mut SubscriptionManager<TestPlatform>, at: u64) {
        let inner = synth_v4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"abcd");
        m.handle_datagram(&AmtMessage::MulticastData { ip_packet: inner }.encode(), at)
            .unwrap();
        drain(m);
    }

    /// Ticks every 250 ms from `from` to `to`, returning what went out as
    /// (time, AMT message type).
    fn run_ticks(m: &mut SubscriptionManager<TestPlatform>, from: u64, to: u64) -> Vec<(u64, u8)> {
        let mut sent = vec![];
        let mut t = from;
        while t <= to {
            m.tick(t).unwrap();
            sent.extend(sent_types(&drain(m)).into_iter().map(|ty| (t, ty)));
            t += 250;
        }
        sent
    }

    /// A relay that serves data every 100 ms until `last_data`, then stops
    /// answering. Returns when its gateway sent the new Discovery.
    fn discovery_after_relay_dies(
        m: &mut SubscriptionManager<TestPlatform>,
        last_data: u64,
    ) -> u64 {
        let mut t = 1_300;
        while t <= last_data {
            feed_data(m, t);
            t += 100;
        }
        let sent = run_ticks(m, last_data, last_data + 20_000);
        assert_eq!(sent[0].1, 0x03, "first a Request: {sent:?}");
        assert!(sent[0].0 - last_data <= 2_250, "{sent:?}");
        assert_eq!(sent[1].1, 0x03, "then the same Request again: {sent:?}");
        let d = sent
            .iter()
            .find(|(_, ty)| *ty == 0x01)
            .expect("a Discovery");
        d.0
    }

    #[test]
    fn a_relay_that_stops_answering_under_a_live_flow_is_rediscovered_within_six_seconds() {
        // keepalive_interval_secs is the relay's Query interval, 100 s+: it must not matter.
        let mut m = live_flow();
        let at = discovery_after_relay_dies(&mut m, 4_000);
        assert!(at - 4_000 <= 6_000, "{} ms", at - 4_000);
        assert_eq!(m.state(), GatewayState::Discovering);
        assert_eq!(
            m.relay_address(),
            Some("192.0.2.96".parse().unwrap()),
            "the configured address, which anycast maps to the next relay"
        );
    }

    #[test]
    fn gateways_that_lose_one_relay_do_not_discover_in_the_same_instant() {
        let mut times = std::collections::BTreeSet::new();
        for seed in 0..8u64 {
            let mut m = live_flow();
            m.platform.set_nonce_seed(seed * 7919 + 1);
            times.insert(discovery_after_relay_dies(&mut m, 4_000));
        }
        assert!(times.len() > 1, "{times:?}");
    }

    #[test]
    fn a_source_that_pauses_under_a_relay_that_answers_causes_no_reconnect() {
        let mut m = live_flow();
        feed_data(&mut m, 2_000);
        let mut t = 2_000;
        let mut nonce = 0;
        let mut requests = 0;
        // 90 s of silence; the relay answers every Request with a Query.
        while t < 92_000 {
            t += 250;
            m.tick(t).unwrap();
            for ev in drain(&mut m) {
                if let Event::Transmit { payload, .. } = ev {
                    assert_ne!(payload[0], 0x01, "Discovery at {t}");
                    if payload[0] == 0x03 {
                        requests += 1;
                        nonce =
                            u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        m.handle_datagram(&refresh_query(nonce, [9; 6]), t + 10)
                            .unwrap();
                        drain(&mut m);
                    }
                }
            }
        }
        assert_ne!(nonce, 0, "a Request was sent");
        assert_eq!(m.state(), GatewayState::Active);
        // Only the query timer probes after the first answer: far fewer than one per 2 s.
        assert!(requests <= 4, "{requests} Requests in 90 s");
    }

    #[test]
    fn a_caller_that_was_away_starts_no_reconnect_when_it_comes_back() {
        let mut m = live_flow();
        feed_data(&mut m, 2_000);
        // The tab stalled, or the app was in the background, for 10 s.
        m.tick(12_000).unwrap();
        assert!(sent_types(&drain(&mut m)).is_empty());
        let sent = run_ticks(&mut m, 12_250, 13_900);
        assert!(sent.is_empty(), "{sent:?}");
        // Its silence counts anew from the return, so a dead relay is still found.
        let sent = run_ticks(&mut m, 14_000, 25_000);
        assert!(sent.iter().any(|(_, ty)| *ty == 0x01), "{sent:?}");
    }

    #[test]
    fn a_flow_without_data_or_without_a_subscription_is_not_watched() {
        let mut m = live_flow();
        assert!(run_ticks(&mut m, 1_300, 30_000)
            .iter()
            .all(|(_, ty)| *ty != 0x01));
        assert_eq!(
            m.next_wakeup_ms(),
            Some(1_200 + 60_000),
            "no silence deadline"
        );
        feed_data(&mut m, 40_000);
        assert_eq!(m.next_wakeup_ms(), Some(42_000));
        m.unsubscribe(&ssm("232.0.0.1", "10.0.0.1"), 40_100)
            .unwrap();
        drain(&mut m);
        let sent = run_ticks(&mut m, 40_250, 60_000);
        assert!(
            sent.iter().all(|(_, ty)| *ty != 0x01 && *ty != 0x03),
            "{sent:?}"
        );
    }

    #[test]
    fn three_silence_reconnects_within_ten_minutes_ask_for_another_relay() {
        let mut m = live_flow();
        let mut t = 1_300;
        for n in 1..=3 {
            // The relay comes back for a burst, then goes quiet again.
            feed_data(&mut m, t);
            let mut done = false;
            let end = t + 20_000;
            while t < end && !done {
                t += 250;
                m.tick(t).unwrap();
                let events = drain(&mut m);
                let warned = events
                    .iter()
                    .any(|ev| matches!(ev, Event::Warning(AmtError::RelayDead)));
                assert_eq!(
                    warned,
                    n == 3 && sent_types(&events).contains(&0x01),
                    "n={n} t={t}"
                );
                if let Some(nonce) = events.iter().find_map(|ev| match ev {
                    Event::Transmit { payload, .. } if payload[0] == 0x01 => {
                        Some(u32::from_be_bytes([
                            payload[4], payload[5], payload[6], payload[7],
                        ]))
                    }
                    _ => None,
                }) {
                    m.handle_datagram(&advertisement(nonce, "192.0.2.96"), t + 10)
                        .unwrap();
                    let rn = request_nonce_from(&drain(&mut m));
                    m.handle_datagram(&refresh_query(rn, [1; 6]), t + 20)
                        .unwrap();
                    drain(&mut m);
                    t += 20;
                    done = true;
                }
            }
            assert!(done, "reconnect {n}");
        }
    }
}
