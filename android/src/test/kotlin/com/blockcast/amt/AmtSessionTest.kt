package com.blockcast.amt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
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

    /** Advertisement, Query, then Multicast Data every 5 ms once an Update arrives (RFC 7450 section 5.1). */
    private class FakeRelay(
        bind: InetAddress = InetAddress.getLoopbackAddress(),
        private val advertised: Byte = 1,
    ) : AutoCloseable {
        private val socket = DatagramSocket(0, bind)
        val port: Int = socket.localPort
        val requests = AtomicInteger()

        @Volatile
        var queryDelayMillis = 0L

        @Volatile
        var answerRequests = true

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
                    val reply = when (buffer[0].toInt()) {
                        1 -> byteArrayOf(2, 0, 0, 0) + nonce + byteArrayOf(127, 0, 0, advertised)
                        3 -> {
                            requests.incrementAndGet()
                            nonces += nonce.toList()
                            Thread.sleep(queryDelayMillis)
                            // Type, flags, Response MAC, Request Nonce, then an opaque query.
                            if (answerRequests) byteArrayOf(4, 0, 1, 2, 3, 4, 5, 6) + nonce + ByteArray(8) else null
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
                    gateway?.let { socket.send(DatagramPacket(data, data.size, it)) }
                    Thread.sleep(5)
                }
            } catch (closed: SocketException) {
            }
        }

        override fun close() = socket.close()
    }
}
