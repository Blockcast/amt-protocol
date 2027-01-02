package com.blockcast.amt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.DatagramPacket
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread

/**
 * [AmtSession] against a loopback fake relay. Needs the host libamt_protocol.so; see
 * `amtNativeDir` in build.gradle.kts.
 */
class AmtSessionTest {
    @Test
    fun refreshesTheTunnelWhileDataIsFlowing() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            val received = AtomicInteger()
            AmtSession(
                "127.0.0.1",
                object : AmtSession.Listener {
                    override fun onPacket(ipPacket: ByteArray) {
                        received.incrementAndGet()
                    }
                },
                relayPort = relay.port,
                refreshIntervalMillis = 200,
            ).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                // Data every 5 ms, so receive() never reaches its 1 s timeout.
                Thread.sleep(1_500)
                assertTrue("no data reached the listener", received.get() > 100)
                assertTrue("no refresh Request while data flowed: ${relay.requests.get()}", relay.requests.get() >= 3)
                assertTrue("answered refreshes reused a nonce", relay.nonces.toSet().size >= 3)
            }
        }
    }

    @Test
    fun aJoinOnALiveTunnelTakesASlowReply() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            val listener = object : AmtSession.Listener {
                override fun onPacket(ipPacket: ByteArray) {}
            }
            // The refresh timer also fires while the slow join waits.
            AmtSession(
                "127.0.0.1",
                listener,
                relayPort = relay.port,
                replyTimeoutMillis = 500,
                refreshIntervalMillis = 400,
            ).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                // Each Query now arrives after the retransmission of its Request.
                relay.queryDelayMillis = 800
                session.join(SsmChannel("203.0.113.9", "232.1.1.2"))
            }
        }
    }

    @Test
    fun aFailedReJoinKeepsTheChannel() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            val listener = object : AmtSession.Listener {
                override fun onPacket(ipPacket: ByteArray) {}
            }
            AmtSession("127.0.0.1", listener, relayPort = relay.port, replyTimeoutMillis = 100).use { session ->
                session.open()
                val channel = SsmChannel("203.0.113.9", "232.1.1.1")
                session.join(channel)
                relay.answerRequests = false
                assertThrows(AmtException::class.java) { session.join(channel) }
                assertEquals(setOf(channel), session.joinedChannels)
                val abandoned = relay.nonces.last()
                assertThrows(AmtException::class.java) { session.join(channel) }
                assertNotEquals("the abandoned Request was resent", abandoned, relay.nonces.last())
            }
        }
    }

    @Test
    fun aLeaveWhoseTeardownFailsStillForgetsTheTunnel() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            relay.supportsTeardown = true
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                // Closing the socket under the session is what makes the Teardown send throw.
                (session.field("socket").get(session) as DatagramSocket).close()
                assertThrows(IOException::class.java) { session.leave() }
                assertEquals(emptySet<SsmChannel>(), session.joinedChannels)
                assertEquals(AmtGateway.State.IDLE, session.state)
            }
        }
    }

    @Test(timeout = 10_000)
    fun aJoinSucceedsOnlyOnceItsChannelWasReported() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, replyTimeoutMillis = 1_000, attempts = 1).use { session ->
                session.open()
                relay.answerRequests = false
                val shared = SsmChannel("203.0.113.9", "232.1.1.1")
                val other = SsmChannel("203.0.113.9", "232.1.1.2")
                val (first, firstFailure) = joinInBackground(session, shared)
                relay.awaitRequests(1)
                Thread.sleep(500)
                val (second, secondFailure) = joinInBackground(session, shared)
                relay.awaitRequests(2)
                // The first join times out while the second still has half its wait left.
                first.join()
                assertEquals(AmtError.TIMEOUT, (firstFailure.get() as AmtException).error)
                relay.answerRequests = true
                session.join(other)
                second.join()
                assertNull(secondFailure.get())
                assertEquals(setOf(shared, other), session.joinedChannels)
            }
        }
    }

    @Test(timeout = 10_000)
    fun leaveFailsAWaitingJoin() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                relay.answerRequests = false
                val channel = SsmChannel("203.0.113.9", "232.1.1.1")
                val (waiting, failure) = joinInBackground(session, channel)
                relay.awaitRequests(1)
                session.leave()
                // Well inside the 3 x 2 s the join would otherwise wait.
                waiting.join(1_000)
                assertFalse("join still waiting after leave", waiting.isAlive)
                assertEquals(AmtError.INVALID_STATE, (failure.get() as AmtException).error)
                relay.answerRequests = true
                session.join(channel)
                assertEquals(setOf(channel), session.joinedChannels)
            }
        }
    }

    @Test(timeout = 10_000)
    fun closeFailsAWaitingJoinWithClosed() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                relay.answerRequests = false
                val (waiting, failure) = joinInBackground(session, SsmChannel("203.0.113.9", "232.1.1.1"))
                relay.awaitRequests(1)
                session.close()
                // Well inside the 3 x 2 s the join would otherwise wait.
                waiting.join(1_000)
                assertFalse("join still waiting after close", waiting.isAlive)
                assertEquals(AmtError.CLOSED, (failure.get() as AmtException).error)
            }
        }
    }

    @Test(timeout = 10_000)
    fun closeDuringTheLastAttemptFailsTheJoinWithClosed() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, attempts = 1).use { session ->
                session.open()
                relay.answerRequests = false
                val (waiting, failure) = joinInBackground(session, SsmChannel("203.0.113.9", "232.1.1.1"))
                relay.awaitRequests(1)
                session.close()
                waiting.join(1_000)
                assertFalse("join still waiting after close", waiting.isAlive)
                assertEquals(AmtError.CLOSED, (failure.get() as AmtException).error)
            }
        }
    }

    @Test(timeout = 10_000)
    fun aCloseAndReopenBeforeAWaitingJoinWakesStillFailsItWithClosed() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                relay.answerRequests = false
                val (waiting, failure) = joinInBackground(session, SsmChannel("203.0.113.9", "232.1.1.1"))
                relay.awaitRequests(1)
                // Holding the lock keeps the join from waking until open() waits for its Advertisement.
                val lock = session.field("lock").get(session) as ReentrantLock
                lock.lock()
                try {
                    session.close()
                    session.open()
                } finally {
                    lock.unlock()
                }
                waiting.join(1_000)
                assertFalse("join still waiting", waiting.isAlive)
                assertEquals(AmtError.CLOSED, (failure.get() as AmtException).error)
            }
        }
    }

    @Test(timeout = 10_000)
    fun openResetsTheDroppedDatagramCount() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                session.close()
                session.field("droppedDatagrams").setLong(session, 5)
                session.open()
                assertEquals(0L, session.droppedDatagrams)
            }
        }
    }

    @Test
    fun openAndJoinDeclareInterruptedException() {
        for (method in listOf(AmtSession::class.java.getMethod("open"), AmtSession::class.java.getMethod("join", SsmChannel::class.java))) {
            assertTrue(method.name, InterruptedException::class.java in method.exceptionTypes)
        }
    }

    @Test(timeout = 10_000)
    fun aReopenWaitsForANewAdvertisement() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, replyTimeoutMillis = 100).use { session ->
                session.open()
                session.close()
                relay.close()
                val failure = assertThrows(AmtException::class.java) { session.open() }
                assertEquals(AmtError.TIMEOUT, failure.error)
            }
        }
    }

    @Test(timeout = 10_000)
    fun anAdvertisementArrivingAsAnAttemptTimesOutLeavesTheRelayDiscovered() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, replyTimeoutMillis = 300).use { session ->
                // Fair, so the lock goes to the threads in the order they queued for it.
                val lock = ReentrantLock(true)
                session.field("lock").set(session, lock)
                session.field("changed").set(session, lock.newCondition())
                val asked = CountDownLatch(1)
                val answer = CountDownLatch(1)
                relay.beforeReply = {
                    if (asked.count > 0) {
                        asked.countDown()
                        answer.await()
                    } else {
                        Thread.sleep(100)
                    }
                }
                var opened: AmtGateway.State? = null
                val opener = thread {
                    session.open()
                    opened = session.state
                }
                asked.await()
                lock.lock()
                try {
                    // The attempt times out, then the Advertisement queues behind it.
                    while (!lock.hasQueuedThread(opener)) Thread.sleep(1)
                    answer.countDown()
                    while (lock.queueLength < 2) Thread.sleep(1)
                } finally {
                    lock.unlock()
                }
                opener.join()
                assertEquals(AmtGateway.State.IDLE, opened)
            }
        }
    }

    @Test(timeout = 10_000)
    fun aLeaveDuringDiscoveryLetsOpenFinish() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, attempts = 1).use { session ->
                val asked = CountDownLatch(1)
                val answer = CountDownLatch(1)
                relay.beforeReply = {
                    asked.countDown()
                    answer.await()
                }
                val failure = AtomicReference<Exception?>()
                val opener = thread {
                    try {
                        session.open()
                    } catch (e: Exception) {
                        failure.set(e)
                    }
                }
                asked.await()
                session.leave()
                answer.countDown()
                opener.join()
                assertNull(failure.get())
                assertEquals(AmtGateway.State.IDLE, session.state)
            }
        }
    }

    @Test(timeout = 10_000)
    fun aJoinInterruptedAfterItsQueryWasHandledSucceeds() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port).use { session ->
                session.open()
                // No receive tick may queue for the lock beside the Query: let the receive
                // already in progress expire, after which the socket blocks without one.
                (session.field("socket").get(session) as java.net.DatagramSocket).soTimeout = 0
                Thread.sleep(1_200)
                val asked = CountDownLatch(1)
                val answer = CountDownLatch(1)
                relay.beforeReply = {
                    asked.countDown()
                    answer.await()
                }
                val channel = SsmChannel("203.0.113.9", "232.1.1.1")
                var interrupted = false
                val failure = AtomicReference<Exception?>()
                val joiner = thread {
                    try {
                        session.join(channel)
                        interrupted = Thread.currentThread().isInterrupted
                    } catch (e: Exception) {
                        failure.set(e)
                    }
                }
                asked.await()
                val lock = session.field("lock").get(session) as ReentrantLock
                lock.lock()
                try {
                    // The receive thread queues with the Query, then the interrupted join behind it.
                    answer.countDown()
                    while (lock.queueLength < 1) Thread.sleep(1)
                    joiner.interrupt()
                    while (lock.queueLength < 2) Thread.sleep(1)
                } finally {
                    lock.unlock()
                }
                joiner.join()
                assertNull(failure.get())
                assertTrue("the interrupt was lost", interrupted)
                assertEquals(setOf(channel), session.joinedChannels)
            }
        }
    }

    private fun AmtSession.field(name: String) =
        AmtSession::class.java.getDeclaredField(name).apply { isAccessible = true }

    private val silent = object : AmtSession.Listener {
        override fun onPacket(ipPacket: ByteArray) {}
    }

    private fun joinInBackground(session: AmtSession, channel: SsmChannel): Pair<Thread, AtomicReference<Exception?>> {
        val failure = AtomicReference<Exception?>()
        val joiner = thread {
            try {
                session.join(channel)
            } catch (e: Exception) {
                failure.set(e)
            }
        }
        return joiner to failure
    }
    // The fake relay's replies to a loopback gateway come from 127.0.0.1, whichever
    // 127/8 address the gateway sent to.

    @Test
    fun joinsWhenRepliesComeFromTheDiscoveryAddress() =
        // As a load balancer does: the Advertisement names 127.0.0.2.
        assertJoinReceivesData(discovery = "127.0.0.1", advertised = 2)

    @Test
    fun joinsWhenRepliesComeFromTheAdvertisedAddress() =
        assertJoinReceivesData(discovery = "127.0.0.2", advertised = 1)

    private fun assertJoinReceivesData(discovery: String, advertised: Byte) {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay(InetAddress.getByName("0.0.0.0"), advertised).use { relay ->
            val data = CountDownLatch(1)
            AmtSession(
                discovery,
                object : AmtSession.Listener {
                    override fun onPacket(ipPacket: ByteArray) = data.countDown()
                },
                relayPort = relay.port,
            ).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                assertTrue("no data reached the listener", data.await(5, TimeUnit.SECONDS))
            }
        }
    }

    @Test(timeout = 10_000)
    fun closeDuringTheLastDiscoveryAttemptFailsOpenWithClosed() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            val asked = CountDownLatch(1)
            relay.beforeReply = { asked.countDown(); Thread.sleep(500) }
            AmtSession("127.0.0.1", silent, relayPort = relay.port, attempts = 1).use { session ->
                val failure = AtomicReference<Exception?>()
                val opening = thread {
                    try {
                        session.open()
                    } catch (e: Exception) {
                        failure.set(e)
                    }
                }
                asked.await()
                session.close()
                opening.join(1_000)
                assertFalse("open still waiting after close", opening.isAlive)
                assertEquals(AmtError.CLOSED, (failure.get() as AmtException).error)
            }
        }
    }

    /** Advertisement, Query, then Multicast Data every 5 ms once an Update arrives (RFC 7450 section 5.1). */
    /** Waits up to [millis] for [condition]. */
    private fun await(millis: Long, condition: () -> Boolean): Boolean {
        val end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis)
        while (System.nanoTime() < end) {
            if (condition()) return true
            Thread.sleep(10)
        }
        return condition()
    }

    @Test(timeout = 20_000)
    fun aRelayThatStopsAnsweringUnderALiveFlowIsRediscoveredWithinSixSeconds() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            // The refresh interval (the relay's Query interval) is far longer than the test.
            AmtSession("127.0.0.1", silent, relayPort = relay.port, refreshIntervalMillis = 100_000).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                Thread.sleep(500)
                assertEquals(1, relay.discoveries.get())
                relay.streaming = false
                relay.answerRequests = false
                assertTrue("no new Discovery", await(6_000) { relay.discoveries.get() == 2 })
                assertTrue("no Request before it", relay.requests.get() >= 3)
            }
        }
    }

    @Test(timeout = 20_000)
    fun aSourceThatPausesUnderARelayThatAnswersCausesNoReconnect() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            AmtSession("127.0.0.1", silent, relayPort = relay.port, refreshIntervalMillis = 100_000).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                Thread.sleep(500)
                relay.streaming = false
                Thread.sleep(8_000)
                assertEquals(1, relay.discoveries.get())
                assertTrue("the source's silence was probed", relay.requests.get() >= 2)
            }
        }
    }

    @Test(timeout = 30_000)
    fun aReaderThatStallsForTenSecondsCausesNoReconnectWhenItComesBack() {
        assumeTrue("host libamt_protocol.so not given (-PamtNativeDir)", System.getProperty("amt.nativeDir") != null)
        FakeRelay().use { relay ->
            val stalled = CountDownLatch(1)
            val first = AtomicInteger()
            val listener = object : AmtSession.Listener {
                override fun onPacket(ipPacket: ByteArray) {
                    if (first.getAndIncrement() == 0) {
                        relay.streaming = false
                        stalled.countDown()
                        Thread.sleep(10_000)
                    }
                }
            }
            AmtSession("127.0.0.1", listener, relayPort = relay.port, refreshIntervalMillis = 100_000).use { session ->
                session.open()
                session.join(SsmChannel("203.0.113.9", "232.1.1.1"))
                stalled.await()
                Thread.sleep(10_500)
                val requests = relay.requests.get()
                // The silence counts anew from the return: no probe within the silence limit.
                Thread.sleep(1_000)
                assertEquals(requests, relay.requests.get())
                assertEquals(1, relay.discoveries.get())
            }
        }
    }

    private class FakeRelay(
        bind: InetAddress = InetAddress.getLoopbackAddress(),
        private val advertised: Byte = 1,
    ) : AutoCloseable {
        private val socket = DatagramSocket(0, bind)
        val port: Int = socket.localPort
        val requests = AtomicInteger()
        val discoveries = AtomicInteger()

        /** Whether the source sends data; false is a paused source or, with [answerRequests] false, a dead relay. */
        @Volatile
        var streaming = true

        @Volatile
        var queryDelayMillis = 0L

        /** Runs on the relay thread before each Advertisement or Query. */
        @Volatile
        var beforeReply: () -> Unit = {}

        @Volatile
        var answerRequests = true

        /** Set the Query's G flag and Gateway Address fields, so the gateway sends a Teardown. */
        @Volatile
        var supportsTeardown = false

        fun awaitRequests(count: Int) {
            while (requests.get() < count) Thread.sleep(5)
        }

        /** The nonce of every Request received. */
        val nonces = CopyOnWriteArrayList<List<Byte>>()

        @Volatile
        private var gateway: InetSocketAddress? = null

        init {
            thread(isDaemon = true) { serve() }
            thread(isDaemon = true) { stream() }
        }

        private fun serve() {
            val buffer = ByteArray(2048)
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                while (true) {
                    socket.receive(packet)
                    val nonce = buffer.copyOfRange(4, 8)
                    val type = buffer[0].toInt()
                    if (type == 1) discoveries.incrementAndGet()
                    if (type == 1 || type == 3) beforeReply()
                    val reply = when (type) {
                        1 -> byteArrayOf(2, 0, 0, 0) + nonce + byteArrayOf(127, 0, 0, advertised)
                        3 -> {
                            requests.incrementAndGet()
                            nonces += nonce.toList()
                            Thread.sleep(queryDelayMillis)
                            // Type, flags, Response MAC, Request Nonce, then an opaque query.
                            val flags: Byte = if (supportsTeardown) 1 else 0
                            val gatewayFields = ByteArray(if (supportsTeardown) 18 else 0)
                            if (answerRequests) byteArrayOf(4, flags, 1, 2, 3, 4, 5, 6) + nonce + ByteArray(8) + gatewayFields else null
                        }
                        5 -> {
                            gateway = packet.socketAddress as InetSocketAddress
                            null
                        }
                        else -> null
                    } ?: continue
                    socket.send(DatagramPacket(reply, reply.size, packet.socketAddress))
                }
            } catch (closed: SocketException) {
            }
        }

        private fun stream() {
            val data = byteArrayOf(6, 0) + ByteArray(28)
            try {
                while (true) {
                    if (streaming) gateway?.let { socket.send(DatagramPacket(data, data.size, it)) }
                    Thread.sleep(5)
                }
            } catch (closed: SocketException) {
            }
        }

        override fun close() = socket.close()
    }
}
