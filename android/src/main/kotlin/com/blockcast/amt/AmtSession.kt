package com.blockcast.amt

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock

/**
 * An AMT tunnel to one relay: owns the UDP socket, drives [AmtGateway] through RFC 7450
 * section 5.2 and delivers the multicast packets it receives to a [Listener] on a
 * background thread.
 *
 * ```kotlin
 * val session = AmtSession("relay.example.net", object : AmtSession.Listener {
 *     override fun onPacket(ipPacket: ByteArray) {
 *         val payload = AmtWire.udpPayload(ipPacket) ?: return
 *         // feed payload to the player
 *     }
 * })
 * session.open()                                      // relay discovery
 * session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
 * // ...
 * session.close()                                     // teardown, socket and native handle released
 * ```
 *
 * [open] and [join] block on relay replies: call them off the main thread, and never from
 * the listener, which runs on the thread that would have to answer. [leave] and [close]
 * are quick. While joined, the tunnel is refreshed every [refreshIntervalMillis] with a
 * Request/Query/Update exchange (section 5.2.3.4.3); a relay drops a tunnel it has not
 * heard from for its group membership interval (260 s by IGMPv3 defaults), so keep the
 * interval well under that.
 *
 * Only IPv4 SSM channels can be joined: see [SsmChannel] and [IgmpSsm]. Leaving one group
 * while keeping the tunnel up needs an IGMP leave report the native surface does not
 * build, so [leave] ends the whole tunnel.
 *
 * @param relayHost IP literal or hostname of the relay (resolved in [open]), or of an
 *   anycast discovery address; the relay named in the Relay Advertisement takes over
 *   from there (section 5.2.3.4.3).
 * @param listener receives packets and the stop notification, on the receive thread.
 * @param relayPort relay UDP port.
 * @param replyTimeoutMillis how long [open] and [join] wait for each relay reply before
 *   retransmitting.
 * @param attempts transmissions per step before [AmtError.TIMEOUT].
 * @param refreshIntervalMillis tunnel refresh period while joined.
 * @param receiveBufferBytes `SO_RCVBUF` of the tunnel socket, 0 for the platform default.
 *   Raise it for high-rate media so bursts are not dropped before the receive thread runs.
 */
class AmtSession @JvmOverloads constructor(
    private val relayHost: String,
    private val listener: Listener,
    private val relayPort: Int = AmtGateway.DEFAULT_PORT,
    private val replyTimeoutMillis: Long = 2_000,
    private val attempts: Int = 3,
    private val refreshIntervalMillis: Long = 60_000,
    private val receiveBufferBytes: Int = 0,
) : AutoCloseable {

    /** Callbacks, invoked on the session's receive thread. */
    interface Listener {
        /**
         * One inner IP packet from the tunnel. The array is fresh per packet, so it may be
         * kept. [AmtWire.udpPayload] strips the IPv4 and UDP headers.
         */
        fun onPacket(ipPacket: ByteArray)

        /**
         * The receive thread exited. [error] is null after [close]; otherwise it is the
         * socket failure, or the exception [onPacket] threw, that ended the session, which
         * has already been closed.
         */
        fun onStopped(error: Exception?) {}

        /**
         * A live flow went silent and the relay did not answer three times within ten
         * minutes: it stays dead whatever it sends in between. The session keeps
         * discovering at the configured address; a caller that has another relay closes
         * this session and opens one to it. Runs on the receive thread, outside the lock.
         */
        fun onRelayDead() {}
    }

    private val lock = ReentrantLock()
    private val changed = lock.newCondition()
    private val refreshNanos = TimeUnit.MILLISECONDS.toNanos(refreshIntervalMillis)
    private var gateway: AmtGateway? = null
    private var socket: DatagramSocket? = null
    private var relay: InetSocketAddress? = null
    private var discovery: InetSocketAddress? = null
    private var discovered = false
    private var updatesSent = 0L
    private var lastRefreshAt = 0L
    /**
     * The Request awaiting its Query. Every join and refresh resends it as is: a new one
     * has a new nonce, so the Query answering this one would be refused.
     */
    private var pendingRequest: ByteArray? = null
    /** The channel of each [join] waiting for a Query. */
    private val joining = ArrayList<SsmChannel>()
    /** [leave] calls so far; a change fails the [join]s that waited across it. */
    private var leaves = 0L
    /** Channels a Membership Update has carried since the last [leave]. */
    private val channels = LinkedHashSet<SsmChannel>()

    /** A live flow that goes quiet is probed within seconds; see [SilenceWatch]. */
    private val silence = SilenceWatch()
    private val silenceReconnects = ArrayDeque<Long>()
    @Volatile
    private var relayDead = false
    /** The Discovery of a silence reconnect, while it waits for its Advertisement or Query, and its resends. */
    private var reconnecting = false
    private var reconnectDiscovery: ByteArray? = null
    private var reconnectAt = 0L
    private var reconnectResends = 0

    /** Datagrams the gateway refused since [open]: stale nonce, malformed, or wrong state. Diagnostics only. */
    @Volatile
    var droppedDatagrams = 0L
        private set

    init {
        require(relayPort in 1..65535) { "relayPort out of range: $relayPort" }
        require(replyTimeoutMillis > 0) { "replyTimeoutMillis must be positive" }
        require(attempts > 0) { "attempts must be positive" }
        require(refreshIntervalMillis > 0) { "refreshIntervalMillis must be positive" }
        require(receiveBufferBytes >= 0) { "receiveBufferBytes must not be negative" }
    }

    /** Gateway state, or null before [open] and after [close]. */
    val state: AmtGateway.State?
        get() = lock.withLock { gateway?.state }

    /** Channels reported to the relay since [open] or the last [leave]. */
    val joinedChannels: Set<SsmChannel>
        get() = lock.withLock { channels.toSet() }

    /**
     * Resolve the relay, bind the tunnel socket, start the receive thread and run relay
     * discovery (section 5.2.3.3). On return the gateway is [AmtGateway.State.IDLE] with
     * the relay known.
     *
     * @throws AmtException [AmtError.TIMEOUT] when no Relay Advertisement arrives; the
     *   session is closed again and [open] may be retried.
     * @throws IOException on resolution or socket failure.
     * @throws IllegalStateException when already open.
     */
    @Throws(IOException::class, InterruptedException::class)
    fun open() {
        val address = InetAddress.getByName(relayHost)
        lock.withLock {
            check(gateway == null) { "session is already open" }
            val gw = AmtGateway.create(checkNotNull(address.hostAddress), relayPort)
            pendingRequest = null
            discovered = false
            droppedDatagrams = 0
            silence.disarm()
            silenceReconnects.clear()
            reconnecting = false
            reconnectDiscovery = null
            val s = DatagramSocket()
            try {
                if (receiveBufferBytes > 0) s.receiveBufferSize = receiveBufferBytes
                s.soTimeout = TICK_MILLIS
            } catch (e: Exception) {
                s.close()
                gw.close()
                throw e
            }
            gateway = gw
            socket = s
            discovery = InetSocketAddress(address, relayPort)
            relay = discovery
            thread(name = "amt-rx", isDaemon = true) { receiveLoop(s) }
        }
        try {
            exchange(
                what = "relay discovery",
                send = { gw ->
                    // A timed-out attempt leaves the gateway DISCOVERING; a fresh nonce needs IDLE.
                    if (gw.state == AmtGateway.State.DISCOVERING) gw.reset()
                    gw.startDiscovery()
                },
                done = { discovered },
            )
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    /**
     * Join [channel]: Request, Membership Query, Membership Update (section 5.2.3.4).
     * Allowed after [open], before or after other joins. On return the gateway is
     * [AmtGateway.State.ACTIVE] and the channel's packets reach the listener.
     *
     * @throws AmtException [AmtError.TIMEOUT] when the relay does not answer,
     *   [AmtError.INVALID_STATE] before [open] or when [leave] is called while waiting,
     *   [AmtError.CLOSED] when [close] is.
     * @throws IOException on socket failure.
     */
    @Throws(IOException::class, InterruptedException::class)
    fun join(channel: SsmChannel) {
        // Held except while waiting, so no Query lands between a timeout and its cleanup.
        lock.withLock {
            val opened = gateway ?: throw AmtException(AmtError.INVALID_STATE, "session is not open")
            joining += channel
            val before = updatesSent
            val generation = leaves
            var joined = false
            try {
                exchange(
                    what = "membership for $channel",
                    send = ::request,
                    done = { updatesSent > before || leaves != generation },
                )
                if (leaves != generation) {
                    // A different gateway means a close() (and maybe an open()) ran meanwhile.
                    val error = if (gateway !== opened) AmtError.CLOSED else AmtError.INVALID_STATE
                    throw AmtException(error, "left while joining $channel")
                }
                joined = true
            } finally {
                // leave() has already forgotten the joins it failed.
                if (leaves == generation) {
                    joining -= channel
                    // No join waits any longer: the next Request starts a new query process.
                    if (!joined && joining.isEmpty()) pendingRequest = null
                }
            }
        }
    }

    /**
     * End the tunnel: send the Teardown (section 5.2.3.7) when the relay supports one,
     * then return the gateway to [AmtGateway.State.IDLE] with the relay still known, so
     * [join] can be called again; discovery still in progress is left alone. A [join] still waiting fails. No-op when the session is
     * closed.
     * Best effort: the Teardown is sent once and not acknowledged, also while a refresh is
     * in flight. If it is lost, or the relay does not support Teardown, the relay forwards
     * until its membership timer expires.
     *
     * @throws IOException on socket failure.
     */
    @Throws(IOException::class)
    fun leave() {
        lock.withLock {
            val gw = gateway ?: return
            try {
                if (gw.state == AmtGateway.State.ACTIVE) gw.sendTeardown()?.let(::sendToRelay)
            } finally {
                channels.clear()
                joining.clear()
                leaves++
                pendingRequest = null
                silence.disarm()
                reconnecting = false
                reconnectDiscovery = null
                // Discovery has no tunnel to end, and a reset would refuse its Advertisement.
                if (gw.state != AmtGateway.State.DISCOVERING) gw.reset()
                changed.signalAll()
            }
        }
    }

    /**
     * [leave] (best effort), then release the socket and the native gateway. The listener
     * gets [Listener.onStopped] with null once the receive thread notices. Idempotent.
     */
    override fun close() {
        lock.withLock {
            val gw = gateway ?: return
            try {
                leave()
            } catch (ignored: Exception) {
                // The relay times the tunnel out on its own.
            }
            gateway = null
            gw.close()
            socket?.close()
            socket = null
            changed.signalAll()
        }
    }

    /**
     * Send [send]'s datagram and wait up to [replyTimeoutMillis] for [done], [attempts] times over.
     * The lock is held except while waiting, so no reply lands between a timeout and what follows.
     */
    private fun exchange(what: String, send: (AmtGateway) -> ByteArray, done: () -> Boolean) {
        lock.withLock {
            repeat(attempts) {
                val gw = gateway ?: throw AmtException(AmtError.CLOSED, "session closed during $what")
                sendToRelay(send(gw))
                var left = TimeUnit.MILLISECONDS.toNanos(replyTimeoutMillis)
                try {
                    while (!done() && gateway != null && left > 0) left = changed.awaitNanos(left)
                } catch (e: InterruptedException) {
                    // A reply handled before the interrupt was seen has taken effect.
                    if (!done()) throw e
                    Thread.currentThread().interrupt()
                }
                if (done()) return
            }
            // close() during the last attempt ends the wait without a reply: not a timeout.
            if (gateway == null) throw AmtException(AmtError.CLOSED, "session closed during $what")
            throw AmtException(AmtError.TIMEOUT, "$what: no reply from $relay after $attempts x $replyTimeoutMillis ms")
        }
    }

    /** Caller holds [lock]. */
    private fun sendToRelay(datagram: ByteArray) {
        val s = socket ?: throw AmtException(AmtError.CLOSED, "session is closed")
        s.send(DatagramPacket(datagram, datagram.size, checkNotNull(relay)))
    }

    private fun receiveLoop(s: DatagramSocket) {
        val buffer = ByteArray(MAX_DATAGRAM)
        val packet = DatagramPacket(buffer, buffer.size)
        var failure: Exception? = null
        try {
            while (true) {
                packet.setData(buffer, 0, buffer.size)
                val received = try {
                    s.receive(packet)
                    true
                } catch (ignored: SocketTimeoutException) {
                    false
                }
                val ipPacket = lock.withLock {
                    val inner = if (received) dispatch(packet.data.copyOf(packet.length), packet.socketAddress) else null
                    // Every pass, not only on timeout: a flowing stream never lets receive() time out.
                    tick()
                    inner
                }
                if (relayDead) {
                    relayDead = false
                    listener.onRelayDead()
                }
                if (ipPacket == null) continue
                listener.onPacket(ipPacket)
            }
        } catch (e: Exception) {
            // A socket we closed ourselves is a normal stop; anything else ends the session.
            if (!s.isClosed) failure = e
        } finally {
            if (failure != null) close()
            listener.onStopped(failure)
        }
    }

    /**
     * Route one datagram through the gateway. Caller holds [lock]. Returns the inner IP
     * packet for Multicast Data, null otherwise.
     * Datagrams [AmtWire.acceptedFrom] refuses are spoofable injection and only counted.
     */
    private fun dispatch(datagram: ByteArray, from: SocketAddress): ByteArray? {
        val gw = gateway ?: return null
        try {
            val type = AmtWire.messageType(datagram)
            if (!AmtWire.acceptedFrom(type, from, relay, discovery)) {
                droppedDatagrams++
                return null
            }
            when (type) {
                AmtWire.MULTICAST_DATA -> {
                    silence.onData(nowMillis())
                    return gw.handleData(datagram)
                }

                AmtWire.RELAY_ADVERTISEMENT -> {
                    gw.handleAdvertisement(datagram)
                    AmtWire.advertisedRelayAddress(datagram)
                        ?.takeUnless { it.isAnyLocalAddress }
                        ?.let { relay = InetSocketAddress(it, relayPort) }
                    discovered = true
                    if (reconnectDiscovery != null) {
                        // A silence reconnect: the Request a join would send, for the channels already joined.
                        reconnectDiscovery = null
                        reconnectAt = nowMillis()
                        reconnectResends = 0
                        sendToRelay(request(gw))
                    }
                    changed.signalAll()
                }

                AmtWire.MEMBERSHIP_QUERY -> {
                    gw.handleQuery(datagram)
                    pendingRequest = null
                    reconnecting = false
                    reconnectDiscovery = null
                    silence.onAnswer()
                    val wanted = channels + joining
                    if (wanted.isEmpty()) {
                        // A Query for a join that was since abandoned: nothing to report.
                        gw.reset()
                        return null
                    }
                    gw.rebindTeardown()?.let(::sendToRelay)
                    for ((source, members) in wanted.groupBy { it.source }) {
                        val report = IgmpSsm.joinReport(source.literal, members.map { it.group.literal })
                        sendToRelay(gw.sendUpdate(report))
                    }
                    channels += joining
                    updatesSent++
                    lastRefreshAt = System.nanoTime()
                    changed.signalAll()
                }

                else -> droppedDatagrams++
            }
        } catch (ignored: AmtException) {
            // Stale nonce, malformed datagram, or a message for a state we are not in.
            droppedDatagrams++
        }
        return null
    }

    /**
     * Refresh the tunnel when due (section 5.2.3.4.3). Caller holds [lock]. The Query the
     * Request draws is answered in [dispatch]. A lost refresh is retried one interval
     * later, so the interval must be a fraction of the relay's membership timer.
     * A Request still unanswered is resent, not replaced.
     */
    private fun tick() {
        val gw = gateway ?: return
        if (reconnecting) {
            resendReconnect(gw)
            return
        }
        if (gw.state != AmtGateway.State.ACTIVE) return
        if (channels.isEmpty()) {
            silence.disarm()
            silenceReconnects.clear()
            return
        }
        val now = nowMillis()
        // Only a tunnel with a subscription is watched.
        when (silence.step(now, ThreadLocalRandom.current().nextLong(SilenceWatch.JITTER_MILLIS))) {
            SilenceWatch.Action.REQUEST -> {
                lastRefreshAt = System.nanoTime()
                try {
                    sendToRelay(request(gw))
                } catch (e: IOException) {
                    silence.unsent() // a probe never sent must not count as unanswered
                }
                return
            }
            SilenceWatch.Action.RESEND -> {
                pendingRequest?.let { try { sendToRelay(it) } catch (ignored: IOException) {} }
                return
            }
            SilenceWatch.Action.RECONNECT -> {
                reconnect(gw, now)
                return
            }
            SilenceWatch.Action.NONE -> {}
        }
        if (System.nanoTime() - lastRefreshAt < refreshNanos) return
        lastRefreshAt = System.nanoTime()
        sendToRelay(request(gw))
    }

    /**
     * The relay has not answered a silent live flow: discover again at the configured
     * address, which an anycast address maps to the next relay. The Advertisement then
     * draws the Request and Update of [dispatch]. Caller holds [lock].
     */
    private fun reconnect(gw: AmtGateway, now: Long) {
        silenceReconnects.removeAll { now - it >= SilenceWatch.DEAD_WINDOW_MILLIS }
        silenceReconnects.addLast(now)
        if (silenceReconnects.size >= SilenceWatch.DEAD_RECONNECTS) relayDead = true
        restartDiscovery(gw, now)
    }

    /** Caller holds [lock]. */
    private fun restartDiscovery(gw: AmtGateway, now: Long) {
        pendingRequest = null
        gw.reset()
        relay = discovery
        discovered = false
        reconnecting = true
        val message = gw.startDiscovery()
        reconnectDiscovery = message
        reconnectAt = now
        reconnectResends = 0
        try {
            sendToRelay(message)
        } catch (ignored: IOException) {
            // Resent below.
        }
    }

    /** A silence reconnect's Discovery, then its Request, is resent once a second, five times at most; then it starts over. */
    private fun resendReconnect(gw: AmtGateway) {
        val now = nowMillis()
        if (now - reconnectAt < SilenceWatch.RESEND_MILLIS) return
        // Nobody answered in time: start over, counted like any silence reconnect so that
        // a dead discovery address ends in onRelayDead.
        if (reconnectResends >= MAX_RECONNECT_RESENDS) return reconnect(gw, now)
        val message = reconnectDiscovery ?: pendingRequest?.takeIf { gw.state == AmtGateway.State.REQUESTING } ?: return
        reconnectAt = now
        reconnectResends++
        try {
            sendToRelay(message)
        } catch (ignored: IOException) {
        }
    }

    private fun nowMillis(): Long = TimeUnit.NANOSECONDS.toMillis(System.nanoTime())

    /** [pendingRequest], built if none is waiting. Caller holds [lock]. */
    private fun request(gw: AmtGateway): ByteArray = pendingRequest ?: run {
        // A Request from REQUESTING is refused, so start over.
        if (gw.state == AmtGateway.State.REQUESTING) gw.reset()
        gw.requestMembership().also { pendingRequest = it }
    }

    /** Dotted-quad text for the native builders, which take strings. */
    private val Inet4Address.literal: String
        get() = checkNotNull(hostAddress)

    private companion object {
        /** Receive timeout: the longest the refresh and silence checks wait when no datagram arrives. */
        const val TICK_MILLIS = 250

        const val MAX_RECONNECT_RESENDS = 5

        /** Largest UDP datagram. */
        const val MAX_DATAGRAM = 65_535
    }
}
