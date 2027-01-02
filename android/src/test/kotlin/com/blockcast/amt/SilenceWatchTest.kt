package com.blockcast.amt

import com.blockcast.amt.SilenceWatch.Action
import org.junit.Assert.assertEquals
import org.junit.Test

class SilenceWatchTest {
    @Test
    fun aQuietFlowIsProbedResentThenGivenUp() {
        val w = SilenceWatch()
        assertEquals(Action.NONE, w.step(10_000, 0)) // never had data
        w.onData(0)
        assertEquals(Action.NONE, w.step(1_999, 0))
        assertEquals(Action.REQUEST, w.step(2_000, 0))
        assertEquals(Action.NONE, w.step(2_999, 0))
        assertEquals(Action.RESEND, w.step(3_000, 0))
        assertEquals(Action.NONE, w.step(4_999, 0))
        assertEquals(Action.RECONNECT, w.step(5_000, 0))
        assertEquals(Action.NONE, w.step(9_000, 0)) // disarmed until data
    }

    @Test
    fun jitterOnlyShortensTheWaitAndNeverBeatsTheResend() {
        var w = SilenceWatch()
        w.onData(0)
        w.step(2_000, 999)
        assertEquals(Action.RESEND, w.step(3_000, 0))
        assertEquals(Action.RECONNECT, w.step(4_001, 0))
        w = SilenceWatch()
        w.onData(0)
        w.step(2_000, 5_000)
        assertEquals(Action.RESEND, w.step(3_000, 0))
        assertEquals(Action.RECONNECT, w.step(3_250, 0))
    }

    @Test
    fun anAnswerMeansOnlyTheSourceIsQuiet() {
        val w = SilenceWatch()
        w.onData(0)
        assertEquals(Action.REQUEST, w.step(2_000, 0))
        w.onAnswer()
        assertEquals(Action.NONE, w.step(60_000, 0))
        w.onData(60_000)
        assertEquals(Action.REQUEST, w.step(62_000, 0))
    }

    @Test
    fun aLateStepMeansTheCallerWasAway() {
        val w = SilenceWatch()
        w.onData(0)
        assertEquals(Action.NONE, w.step(12_000, 0))
        assertEquals(Action.NONE, w.step(13_999, 0))
        assertEquals(Action.REQUEST, w.step(14_000, 0))
    }

    @Test
    fun aRequestThatCouldNotBeSentStartsNoClock() {
        val w = SilenceWatch()
        w.onData(0)
        assertEquals(Action.REQUEST, w.step(2_000, 0))
        w.unsent()
        assertEquals(Action.REQUEST, w.step(2_001, 0))
    }
}
