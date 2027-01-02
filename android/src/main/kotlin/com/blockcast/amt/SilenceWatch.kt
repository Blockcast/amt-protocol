package com.blockcast.amt

/**
 * Decides what a gateway does when a live flow goes quiet, so that a dead relay is noticed
 * within seconds instead of at the relay's own Query interval (100 to 115 s). Same rules
 * and numbers as go-amt `silence.go` (go-amt#262) and the Rust `subscription::silence`.
 *
 * A relay that answers the Request lives and only the source is quiet: after that nothing
 * happens until data comes back. Times are milliseconds on one monotonic clock. Not thread
 * safe: the caller holds its own lock.
 */
internal class SilenceWatch {
    enum class Action { NONE, REQUEST, RESEND, RECONNECT }

    private class Probe(val at: Long, val giveUpMillis: Long) {
        var resent = false
        var answered = false
    }

    private var armed = false
    private var lastDataAt = 0L
    private var heldAt = 0L
    private var probe: Probe? = null

    fun onData(now: Long) {
        armed = true
        lastDataAt = now
        probe = null
    }

    /** A Query came: the relay lives. */
    fun onAnswer() {
        probe?.answered = true
    }

    /** Takes back a Request that could not be sent: no clock runs for it. */
    fun unsent() {
        probe = null
    }

    /** Starts the silence anew at [now], without a Request for it. */
    fun hold(now: Long) {
        heldAt = now
        probe = null
    }

    /** Ends the watch until data comes again. */
    fun disarm() {
        armed = false
        probe = null
    }

    /** When [step] next has something to do, or null. */
    fun deadline(): Long? {
        if (!armed) return null
        val p = probe ?: return maxOf(lastDataAt, heldAt) + LIMIT_MILLIS
        if (p.answered) return null
        return p.at + if (p.resent) p.giveUpMillis else minOf(RESEND_MILLIS, p.giveUpMillis)
    }

    /** [jitterMillis] is random below [JITTER_MILLIS]; it shortens the wait for a reconnect. */
    fun step(now: Long, jitterMillis: Long): Action {
        val due = deadline() ?: return Action.NONE
        if (now < due) return Action.NONE
        if (now >= due + AWAY_MILLIS) {
            // Not running when due (app in the background, reader stalled): the relay's
            // answers lay unread, so the silence says nothing about it.
            hold(now)
            return Action.NONE
        }
        val p = probe
        if (p == null) {
            probe = Probe(now, maxOf(ANSWER_MILLIS - jitterMillis, RESEND_MILLIS + 250))
            return Action.REQUEST
        }
        if (!p.resent && now < p.at + p.giveUpMillis) {
            p.resent = true
            return Action.RESEND
        }
        disarm()
        return Action.RECONNECT
    }

    companion object {
        const val LIMIT_MILLIS = 2_000L
        const val ANSWER_MILLIS = 3_000L
        const val RESEND_MILLIS = 1_000L
        const val JITTER_MILLIS = 1_000L
        const val AWAY_MILLIS = 1_000L

        /** Silence reconnects to one relay within [DEAD_WINDOW_MILLIS] that ask for another relay. */
        const val DEAD_RECONNECTS = 3
        const val DEAD_WINDOW_MILLIS = 600_000L
    }
}
