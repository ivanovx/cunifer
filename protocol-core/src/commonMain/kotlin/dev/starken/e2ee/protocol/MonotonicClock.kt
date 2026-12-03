package dev.starken.e2ee.protocol

import kotlin.time.TimeSource

internal object MonotonicClock {
    private val start = TimeSource.Monotonic.markNow()

    fun nowMillis(): Long = start.elapsedNow().inWholeMilliseconds
}
