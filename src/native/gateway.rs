//! AsyncAmtGateway: tokio wrapper around one SubscriptionManager.
//!
//! Owns one UdpSocket bound for the relay's family. Drives SubscriptionManager
//! via select! over: command channel, socket recv, sleep timer, shutdown.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::platform::NativePlatform;
use crate::config::AmtConfig;
use crate::driad::DriadRelayAddress;
use crate::error::AmtError;
use crate::gateway::{GatewayState, GroupKey};
use crate::messages::{AmtMessage, MessageType};
use crate::subscription::{Event, SubscriptionManager, UNSOLICITED_REPORT_INTERVAL_MS};

/// Public data event: one demultiplexed inner UDP packet.
#[derive(Debug, Clone)]
pub struct DataEvent {
    pub src: IpAddr,
    pub group: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Bytes,
}

#[derive(Debug)]
pub(crate) enum Cmd {
    Subscribe {
        key: GroupKey,
        ack: oneshot::Sender<Result<()>>,
    },
    Unsubscribe {
        key: GroupKey,
        ack: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        ack: oneshot::Sender<Result<()>>,
    },
}

pub struct AsyncAmtGateway {
    /// The relay (discovery) address this gateway tunnels to.
    pub(crate) relay: IpAddr,
    pub(crate) cmd_tx: mpsc::Sender<Cmd>,
    pub(crate) data_tx: broadcast::Sender<DataEvent>,
    pub(crate) state: Arc<AtomicU8>,
    pub(crate) task: Mutex<Option<JoinHandle<()>>>,
    /// Holds a fatal runtime error (socket bind/send/recv unrecoverable) if
    /// the spawned task exited because of one. `shutdown()` checks this and
    /// returns Err(...) instead of Ok(()) when set.
    pub(crate) fatal: Arc<Mutex<Option<anyhow::Error>>>,
    /// Keep-alive Membership Updates SUCCESSFULLY transmitted, i.e. the
    /// Updates answering a relay Query to a query-timer Request after the
    /// handshake (RFC 7450 §5.2.3.5.4). Incremented only once `send_to` has
    /// returned Ok. The initial current-state Update is excluded because the
    /// manager labels it `keepalive: false` on the event itself.
    ///
    /// Since the manager refreshes with a Request rather than a bare Update
    /// (BLO-51065), each one exists only because the relay answered that
    /// Request: >= 1 is relay-originated evidence that the relay still
    /// authenticates this tunnel, not merely client-side emission. It is NOT
    /// relay-side forwarding state; that must come from the relay
    /// (`amt_relay_active_tunnels`) — see BLO-33457.
    pub(crate) keepalives: Arc<AtomicU64>,
    /// When the latest of `keepalives` left the process.
    pub(crate) last_keepalive: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Datagrams received from the relay over this tunnel's socket, all types,
    /// and during discovery any sender's Relay Advertisement. Relay-originated
    /// after the handshake, so an increase is positive evidence the relay is
    /// still talking to us; no increase is NOT evidence of death, because an
    /// AMT relay owes an idle established gateway no unprompted traffic.
    pub(crate) rx_datagrams: Arc<AtomicU64>,
}

pub struct AsyncAmtGatewayBuilder {
    relay: Option<IpAddr>,
    relay_port: u16,
    keepalive: Duration,
    log_target: &'static str,
    data_capacity: usize,
    recv_buf_bytes: usize,
    force_teardown: bool,
}

impl AsyncAmtGateway {
    pub fn builder(relay: IpAddr) -> AsyncAmtGatewayBuilder {
        AsyncAmtGatewayBuilder {
            relay: Some(relay),
            relay_port: 2268,
            keepalive: Duration::from_secs(AmtConfig::DEFAULT_KEEPALIVE_SECS as u64),
            log_target: "amt",
            data_capacity: 1024,
            recv_buf_bytes: 65535,
            force_teardown: false,
        }
    }

    /// Construct a builder that will DRIAD-resolve the relay from `source`
    /// when `.build()` is awaited, walking the candidates until one accepts
    /// the handshake.
    pub fn builder_for_source(source: IpAddr) -> AsyncAmtGatewayBuilderForSource {
        AsyncAmtGatewayBuilderForSource {
            source,
            nameservers: None,
            discovery_timeout: None,
            relay_port: 2268,
            keepalive: Duration::from_secs(AmtConfig::DEFAULT_KEEPALIVE_SECS as u64),
            log_target: "amt",
            force_teardown: false,
        }
    }

    /// The relay (discovery) address this gateway was built for: the explicit
    /// one, or the DRIAD candidate that accepted the handshake.
    pub fn relay(&self) -> IpAddr {
        self.relay
    }

    pub fn state(&self) -> GatewayState {
        match self.state.load(Ordering::SeqCst) {
            0 => GatewayState::Idle,
            1 => GatewayState::Discovering,
            2 => GatewayState::Requesting,
            3 => GatewayState::Querying,
            4 => GatewayState::Active,
            _ => GatewayState::Closed,
        }
    }

    pub fn subscribe_data(&self) -> broadcast::Receiver<DataEvent> {
        self.data_tx.subscribe()
    }

    /// Keep-alive Membership Updates sent since the handshake completed.
    /// See the field docs for exactly what this does and does not witness.
    pub fn keepalives_sent(&self) -> u64 {
        self.keepalives.load(Ordering::Relaxed)
    }

    /// Time since the latest keep-alive Update was sent, i.e. since the relay
    /// last answered a query-timer Request. `None` before the first one.
    pub fn since_last_keepalive(&self) -> Option<std::time::Duration> {
        self.last_keepalive.lock().unwrap().map(|t| t.elapsed())
    }

    /// Datagrams received from the relay on this tunnel's socket.
    pub fn rx_datagrams(&self) -> u64 {
        self.rx_datagrams.load(Ordering::Relaxed)
    }

    /// True once the runtime task has recorded an unrecoverable socket error.
    ///
    /// This is the INSTRUMENT failing, not the relay withdrawing state, and the
    /// distinction matters to anything measuring a ceiling: a host-side send
    /// failure at high tunnel counts must not be recorded as a relay-side knee
    /// (BLO-33457). `state()` alone is not a sufficient liveness test — prefer
    /// checking this first when classifying a tunnel.
    pub async fn has_fatal(&self) -> bool {
        self.fatal.lock().await.is_some()
    }

    pub async fn subscribe(&self, group: IpAddr, source: Option<IpAddr>) -> Result<()> {
        let key = GroupKey { group, source };
        let (ack, rx) = oneshot::channel::<Result<()>>();
        self.cmd_tx
            .send(Cmd::Subscribe { key, ack })
            .await
            .map_err(|_| anyhow!("AsyncAmtGateway task is gone"))?;
        rx.await.map_err(|_| anyhow!("subscribe ack dropped"))?
    }

    pub async fn unsubscribe(&self, group: IpAddr, source: Option<IpAddr>) -> Result<()> {
        let key = GroupKey { group, source };
        let (ack, rx) = oneshot::channel::<Result<()>>();
        self.cmd_tx
            .send(Cmd::Unsubscribe { key, ack })
            .await
            .map_err(|_| anyhow!("AsyncAmtGateway task is gone"))?;
        rx.await.map_err(|_| anyhow!("unsubscribe ack dropped"))?
    }

    /// Initiate graceful shutdown. Waits for the runtime task to finish, which
    /// first sends any leave retransmission still owed: at once if the relay
    /// takes a Teardown, else on schedule, taking at most
    /// [`UNSOLICITED_REPORT_INTERVAL_MS`] longer.
    /// Returns `Err(...)` if a fatal runtime error was observed during the
    /// lifetime of this gateway.
    pub async fn shutdown(self) -> Result<()> {
        let (ack, rx) = oneshot::channel::<Result<()>>();
        let _ = self.cmd_tx.send(Cmd::Shutdown { ack }).await;
        let _ = rx.await;
        let mut guard = self.task.lock().await;
        if let Some(handle) = guard.take() {
            handle.await.map_err(|e| anyhow!("task join: {e}"))?;
        }
        if let Some(e) = self.fatal.lock().await.take() {
            return Err(e);
        }
        Ok(())
    }
}

impl AsyncAmtGatewayBuilder {
    pub fn relay_port(mut self, port: u16) -> Self {
        self.relay_port = port;
        self
    }
    pub fn keepalive(mut self, d: Duration) -> Self {
        self.keepalive = d;
        self
    }
    pub fn log_target(mut self, t: &'static str) -> Self {
        self.log_target = t;
        self
    }
    /// Send a Teardown on shutdown even to a relay that set no G flag
    /// ([`AmtConfig::force_teardown`]). Relay-side billing tests only.
    pub fn force_teardown(mut self, on: bool) -> Self {
        self.force_teardown = on;
        self
    }
    /// Slots in this gateway's data broadcast ring. Default 1024.
    ///
    /// tokio preallocates the ring, so this is per-gateway resident memory —
    /// at the default it is ~100 KiB, which is invisible for one gateway and
    /// is ~1 GiB across 8192 of them. A caller holding many gateways purely
    /// for tunnel state (BLO-33457) should set this to a small value: the
    /// ceiling it would otherwise measure is this allocation, not the relay.
    pub fn data_capacity(mut self, n: usize) -> Self {
        self.data_capacity = n.max(1);
        self
    }

    /// Per-gateway UDP receive buffer, in bytes. Default 65535 (max UDP
    /// payload). This is one heap allocation per gateway, so it is also
    /// per-tunnel resident memory: ~512 MiB across 8192 gateways at the
    /// default.
    ///
    /// **A datagram longer than this is silently TRUNCATED by `recv_from`,**
    /// which for a data-carrying tunnel means corrupt inner packets rather
    /// than a visible error. Only lower it for control-plane-only use where
    /// no multicast data is expected (BLO-33457 tunnel-state ramp).
    pub fn recv_buf_bytes(mut self, n: usize) -> Self {
        self.recv_buf_bytes = n.max(576);
        self
    }

    /// Build and spawn the runtime task.
    pub async fn build(self) -> Result<AsyncAmtGateway> {
        let relay = self.relay.ok_or_else(|| anyhow!("relay address not set"))?;
        let sock = UdpSocket::bind(wildcard_for(relay)).await?;
        Ok(self.spawn_on(relay, sock))
    }

    /// Spawn the runtime task on `sock`, an unconnected socket of `relay`'s
    /// family.
    fn spawn_on(self, relay: IpAddr, sock: UdpSocket) -> AsyncAmtGateway {
        let mut cfg = AmtConfig::new(relay, Some(self.relay_port));
        cfg.keepalive_interval_secs = self.keepalive.as_secs() as u32;
        cfg.force_teardown = self.force_teardown;

        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(32);
        let (data_tx, _) = broadcast::channel::<DataEvent>(self.data_capacity);
        let state = Arc::new(AtomicU8::new(state_to_u8(GatewayState::Idle)));
        let fatal: Arc<Mutex<Option<anyhow::Error>>> = Arc::new(Mutex::new(None));
        let keepalives = Arc::new(AtomicU64::new(0));
        let last_keepalive = Arc::new(std::sync::Mutex::new(None));
        let rx_datagrams = Arc::new(AtomicU64::new(0));

        let task = tokio::spawn(run_task(
            sock,
            cfg,
            cmd_rx,
            data_tx.clone(),
            state.clone(),
            fatal.clone(),
            keepalives.clone(),
            last_keepalive.clone(),
            rx_datagrams.clone(),
            self.recv_buf_bytes,
            self.log_target,
        ));

        AsyncAmtGateway {
            relay,
            cmd_tx,
            data_tx,
            state,
            task: Mutex::new(Some(task)),
            fatal,
            keepalives,
            last_keepalive,
            rx_datagrams,
        }
    }
}

/// The wildcard bind address, any port, in `relay`'s family.
fn wildcard_for(relay: IpAddr) -> &'static str {
    match relay {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    }
}

fn state_to_u8(s: GatewayState) -> u8 {
    match s {
        GatewayState::Idle => 0,
        GatewayState::Discovering => 1,
        GatewayState::Requesting => 2,
        GatewayState::Querying => 3,
        GatewayState::Active => 4,
        GatewayState::Closed => 5,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_task(
    sock: UdpSocket,
    cfg: AmtConfig,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    data_tx: broadcast::Sender<DataEvent>,
    state: Arc<AtomicU8>,
    fatal: Arc<Mutex<Option<anyhow::Error>>>,
    keepalives: Arc<AtomicU64>,
    last_keepalive: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    rx_datagrams: Arc<AtomicU64>,
    recv_buf_bytes: usize,
    _log_target: &'static str,
) {
    let platform = Arc::new(NativePlatform::new());
    let discovery = SocketAddr::new(cfg.relay_address, cfg.relay_port);
    let mut mgr = SubscriptionManager::new(cfg, platform.clone());
    let mut buf = vec![0u8; recv_buf_bytes];
    let mut shutdown_ack: Option<oneshot::Sender<Result<()>>> = None;
    // Queries the sender check ignored in this connection attempt: how many,
    // and the latest sender.
    let mut ignored: Option<(u64, SocketAddr)> = None;
    // Set by Cmd::Shutdown: when to stop waiting for owed leaves.
    let mut shutdown_by: Option<Instant> = None;

    loop {
        // Compute next wake. If no timer is armed, sleep a long time.
        let next_wake = mgr
            .next_wakeup_ms()
            .map(|ms| Instant::now() + duration_until(ms, now_ms_local()))
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        let next_wake = shutdown_by.map_or(next_wake, |by| next_wake.min(by));

        tokio::select! {
            biased;

            // Not read while shutting down: a caller that drops its shutdown()
            // future closes the channel, and must not cost the Teardown.
            maybe_cmd = cmd_rx.recv(), if shutdown_ack.is_none() => {
                let Some(cmd) = maybe_cmd else { break; };
                // A subscribe while Idle starts a new connection attempt.
                if matches!(cmd, Cmd::Subscribe { .. }) && mgr.state() == GatewayState::Idle {
                    ignored = None;
                }
                handle_cmd(&mut mgr, cmd, now_ms_local(), &mut shutdown_ack);
                if shutdown_ack.is_some() {
                    shutdown_by = Some(
                        Instant::now() + Duration::from_millis(UNSOLICITED_REPORT_INTERVAL_MS),
                    );
                }
            }

            r = sock.recv_from(&mut buf) => {
                match r {
                    // An anycast relay sends its Advertisement from its own
                    // address, so during discovery only the nonce decides.
                    Ok((n, from))
                        if !super::from_relay(from, discovery, mgr.relay_address())
                            && !(mgr.state() == GatewayState::Discovering
                                && buf[..n].first()
                                    == Some(&(MessageType::RelayAdvertisement as u8))) =>
                    {
                        // Count only an answer to our Request: any stranger can
                        // send a Query, but not one with the Request's nonce.
                        if matches!(
                            AmtMessage::decode(&buf[..n]),
                            Ok(AmtMessage::MembershipQuery { request_nonce, .. })
                                if Some(request_nonce) == mgr.request_nonce()
                        ) {
                            ignored = Some((ignored.map_or(0, |(count, _)| count) + 1, from));
                        }
                        // Never louder: any stranger can send these.
                        tracing::debug!(target: "amt", %from, "ignored: not from the relay in use");
                    }
                    Ok((n, _)) => {
                        rx_datagrams.fetch_add(1, Ordering::Relaxed);
                        // A datagram that exactly fills the buffer was almost
                        // certainly truncated by recv_from — the kernel gives us
                        // no way to tell those apart, and the excess is simply
                        // discarded. Silent truncation is the real hazard of the
                        // `recv_buf_bytes` knob (a lowered control-plane buffer
                        // corrupts inner packets rather than erroring), so make
                        // it audible instead of letting it corrupt quietly.
                        if n == buf.len() {
                            tracing::warn!(
                                target: "amt",
                                bytes = n,
                                "datagram filled the receive buffer and was probably \
                                 TRUNCATED; raise recv_buf_bytes if this tunnel carries data"
                            );
                        }
                        let _ = mgr.handle_datagram(&buf[..n], now_ms_local());
                    }
                    Err(e) => {
                        tracing::error!(target: "amt", error=?e, "socket recv error (fatal)");
                        *fatal.lock().await = Some(anyhow!("socket recv: {e}"));
                        break;
                    }
                }
            }

            _ = tokio::time::sleep_until(next_wake) => {}
        }
        // Every pass, not only on the timer: steady traffic never lets it fire.
        let _ = mgr.tick(now_ms_local());

        // A relay without Teardown support needs the owed leaves. They only go
        // out while Active, hence the time limit.
        if shutdown_by
            .is_some_and(|by| !mgr.leave_holds_shutdown().unwrap_or(false) || Instant::now() >= by)
        {
            shutdown_by = None;
            if let Err(e) = mgr.shutdown(now_ms_local()) {
                if let Some(ack) = shutdown_ack.take() {
                    let _ = ack.send(Err(anyhow!(e)));
                }
            }
        }

        // Drain events emitted this turn.
        while let Some(ev) = mgr.poll_event() {
            match ev {
                Event::Transmit {
                    dst,
                    port,
                    payload,
                    keepalive,
                } => {
                    let target = SocketAddr::new(dst, port);
                    if let Err(e) = sock.send_to(&payload, target).await {
                        tracing::error!(target: "amt", error=?e, "socket send error (fatal)");
                        *fatal.lock().await = Some(anyhow!("socket send: {e}"));
                    } else if keepalive {
                        // Only after the datagram has actually left the process.
                        // Counting before the send let a FAILED keep-alive leave
                        // `state == Active && keepalives_sent >= 1`, which is the
                        // exact shape a caller reads as a surviving tunnel.
                        keepalives.fetch_add(1, Ordering::Relaxed);
                        *last_keepalive.lock().unwrap() = Some(std::time::Instant::now());
                    }
                }
                Event::Data {
                    src,
                    group,
                    src_port,
                    dst_port,
                    payload,
                } => {
                    let _ = data_tx.send(DataEvent {
                        src,
                        group,
                        src_port,
                        dst_port,
                        payload: Bytes::from(payload),
                    });
                }
                Event::HandshakeComplete => {
                    state.store(state_to_u8(GatewayState::Active), Ordering::SeqCst);
                    tracing::info!(target: "amt", "AMT tunnel up");
                }
                Event::Warning(e) => match (&e, ignored) {
                    // Once per connection attempt. Not on DiscoveryFailed: an
                    // Advertisement passes the check from any sender.
                    (AmtError::QueryFailed, Some((count, from))) => {
                        tracing::warn!(
                            target: "amt",
                            error = ?e,
                            ignored = count,
                            last_from = %from,
                            "gave up after ignoring Queries not from the relay in use; \
                             the relay likely answers from another address or port"
                        );
                    }
                    _ => tracing::warn!(target: "amt", error=?e, "subscription warning"),
                },
            }
        }
        state.store(state_to_u8(mgr.state()), Ordering::SeqCst);

        // Exit when manager is closed (shutdown completed) OR a fatal error.
        if mgr.is_closed() || fatal.lock().await.is_some() {
            if let Some(ack) = shutdown_ack.take() {
                let _ = ack.send(Ok(()));
            }
            break;
        }
    }

    // Every exit above means this task is gone: graceful close, dropped command
    // channel, or a fatal socket error. `mgr` does not observe socket failures,
    // so after a fatal send/recv it still reports `Active` — and the store above
    // would publish that as the final public state, leaving a DEAD tunnel
    // readable as a live one. The recv-error arm also breaks past that store
    // entirely. Publishing Closed here is what makes `state()` honest on every
    // path, so no caller can count a dead gateway as occupancy (BLO-33457).
    state.store(state_to_u8(GatewayState::Closed), Ordering::SeqCst);
}

fn handle_cmd(
    mgr: &mut SubscriptionManager<NativePlatform>,
    cmd: Cmd,
    now_ms: u64,
    shutdown_ack: &mut Option<oneshot::Sender<Result<()>>>,
) {
    match cmd {
        Cmd::Subscribe { key, ack } => {
            let _ = ack.send(mgr.subscribe(key, now_ms).map_err(|e| anyhow!(e)));
        }
        Cmd::Unsubscribe { key, ack } => {
            let _ = ack.send(mgr.unsubscribe(&key, now_ms).map_err(|e| anyhow!(e)));
        }
        Cmd::Shutdown { ack } => *shutdown_ack = Some(ack),
    }
}

pub struct AsyncAmtGatewayBuilderForSource {
    source: IpAddr,
    nameservers: Option<Vec<SocketAddr>>,
    discovery_timeout: Option<Duration>,
    relay_port: u16,
    keepalive: Duration,
    log_target: &'static str,
    force_teardown: bool,
}

impl AsyncAmtGatewayBuilderForSource {
    pub fn relay_port(mut self, port: u16) -> Self {
        self.relay_port = port;
        self
    }
    /// See [`AsyncAmtGatewayBuilder::force_teardown`].
    pub fn force_teardown(mut self, on: bool) -> Self {
        self.force_teardown = on;
        self
    }
    pub fn keepalive(mut self, d: Duration) -> Self {
        self.keepalive = d;
        self
    }
    pub fn log_target(mut self, t: &'static str) -> Self {
        self.log_target = t;
        self
    }

    /// Ask these nameservers instead of the ones in /etc/resolv.conf.
    pub fn nameservers(mut self, nameservers: Vec<SocketAddr>) -> Self {
        self.nameservers = Some(nameservers);
        self
    }

    /// Fail [`build`](Self::build) if resolving and walking the candidates
    /// has not produced a relay within `limit`. Without it the walk is bounded
    /// only by the candidate cap ([`super::resolver::MAX_CANDIDATES`]): each
    /// unreachable candidate costs the full discovery and request budget.
    pub fn discovery_timeout(mut self, limit: Duration) -> Self {
        self.discovery_timeout = Some(limit);
        self
    }

    /// Resolve the source's most preferred DRIAD candidates (at most
    /// [`super::resolver::MAX_CANDIDATES`]), then walk them in
    /// precedence order (ties shuffled, RFC 8777 §3.1.2) until one completes
    /// the RFC 8777 §3.2.3 handshake, and build the gateway for that relay.
    /// [`AsyncAmtGateway::relay`] reports which one it was.
    pub async fn build(self) -> Result<AsyncAmtGateway> {
        let source = self.source;
        match self.discovery_timeout {
            Some(limit) => tokio::time::timeout(limit, self.discover())
                .await
                .map_err(|_| {
                    anyhow!("DRIAD found no working relay for {source} within {limit:?}")
                })?,
            None => self.discover().await,
        }
    }

    async fn discover(self) -> Result<AsyncAmtGateway> {
        let candidates = match &self.nameservers {
            Some(nameservers) => {
                super::resolver::resolve_candidates_via(self.source, nameservers).await?
            }
            None => super::resolver::resolve_amt_relay_candidates(self.source).await?,
        };
        let mut last_err: Option<anyhow::Error> = None;
        for candidate in &candidates {
            let DriadRelayAddress::Ip(relay) = candidate.relay else {
                continue;
            };
            let sock = UdpSocket::bind(wildcard_for(relay)).await?;
            match super::probe::handshake(&sock, SocketAddr::new(relay, self.relay_port)).await {
                Ok(()) => {
                    tracing::info!(
                        target: "amt",
                        relay = %relay,
                        precedence = candidate.precedence,
                        candidates = candidates.len(),
                        "DRIAD relay accepted the handshake"
                    );
                    // The gateway keeps the socket the check ran on: a relay
                    // that keys its tunnel by our address answers every later
                    // Request at the check's port (see `probe`).
                    return Ok(AsyncAmtGateway::builder(relay)
                        .relay_port(self.relay_port)
                        .keepalive(self.keepalive)
                        .log_target(self.log_target)
                        .force_teardown(self.force_teardown)
                        .spawn_on(relay, sock));
                }
                Err(e) => {
                    tracing::warn!(
                        target: "amt",
                        relay = %relay,
                        precedence = candidate.precedence,
                        error = %e,
                        "DRIAD relay failed the handshake; trying the next candidate"
                    );
                    last_err = Some(e.context(format!("DRIAD relay {relay}")));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("DRIAD offered no relay for {}", self.source)))
    }
}

fn now_ms_local() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time before epoch")
        .as_millis() as u64
}

fn duration_until(deadline_ms: u64, now_ms: u64) -> Duration {
    if deadline_ms <= now_ms {
        Duration::from_millis(1)
    } else {
        Duration::from_millis(deadline_ms - now_ms)
    }
}
