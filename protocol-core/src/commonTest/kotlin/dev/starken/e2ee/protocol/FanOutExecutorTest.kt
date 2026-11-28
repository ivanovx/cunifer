package dev.starken.e2ee.protocol

import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class FanOutExecutorTest {
    private fun targets(n: Int) = List(n) { PeerAddress("bob", it) }

    @Test
    fun oneDeviceFailingDoesNotAbortTheOthers() = runTest {
        val result = FanOutExecutor().execute(targets(4)) { t ->
            if (t.deviceId == 2) throw ProtocolError.SessionNotFound()
            "ct-${t.deviceId}"
        }
        assertEquals(setOf(0, 1, 3), result.successes.keys.map { it.deviceId }.toSet())
        assertEquals("ct-3", result.successes[PeerAddress("bob", 3)])
        assertIs<ProtocolError.SessionNotFound>(result.failures[PeerAddress("bob", 2)])
        assertTrue(!result.isComplete)
    }

    @Test
    fun resultsFollowTargetOrder() = runTest {
        val result = FanOutExecutor().execute(targets(5)) { it.deviceId }
        assertEquals(listOf(0, 1, 2, 3, 4), result.successes.values.toList())
        assertTrue(result.isComplete)
    }

    @Test
    fun concurrencyIsBounded() = runTest {
        var inFlight = 0
        var peak = 0
        FanOutExecutor(maxConcurrency = 2).execute(targets(6)) {
            inFlight++
            peak = maxOf(peak, inFlight)
            delay(10)
            inFlight--
        }
        assertEquals(2, peak)
    }

    @Test
    fun unexpectedExceptionsPropagate() = runTest {
        assertFailsWith<IllegalStateException> {
            FanOutExecutor().execute(targets(3)) { t -> if (t.deviceId == 1) error("bug") else t.deviceId }
        }
    }

    @Test
    fun duplicateTargetsAreRejectedAndEmptyIsFine() = runTest {
        assertFailsWith<IllegalArgumentException> { FanOutExecutor().execute(listOf(PeerAddress("a", 1), PeerAddress("a", 1))) { 1 } }
        assertTrue(FanOutExecutor().execute(emptyList()) { 1 }.isComplete)
    }
}
