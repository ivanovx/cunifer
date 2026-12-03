package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SkippedKeyCacheTest {
    private val id = byteArrayOf(1, 2, 3)
    private fun mk(b: Int) = SecretBytes.adopt(ByteArray(32) { b.toByte() })

    @Test
    fun evictsOldestWhenFull() = runTest {
        val cache = InMemorySkippedKeyCache(maxEntries = 2, ttlMillis = 1_000, nowMillis = { 0L })
        cache.putBounded("s", id, 1, mk(1))
        cache.putBounded("s", id, 2, mk(2))
        cache.putBounded("s", id, 3, mk(3))
        assertNull(cache.get("s", id, 1))
        assertNotNull(cache.get("s", id, 2))
        assertNotNull(cache.get("s", id, 3))
    }

    @Test
    fun entriesExpire() = runTest {
        var now = 0L
        val cache = InMemorySkippedKeyCache(maxEntries = 10, ttlMillis = 1_000, nowMillis = { now })
        cache.putBounded("s", id, 1, mk(1))
        now = 999
        assertNotNull(cache.get("s", id, 1))
        now = 1_001
        assertNull(cache.get("s", id, 1))
    }

    @Test
    fun getDoesNotConsumeButRemoveDoes() = runTest {
        val cache = InMemorySkippedKeyCache(maxEntries = 10, ttlMillis = 1_000, nowMillis = { 0L })
        cache.putBounded("s", id, 7, mk(7))
        assertNotNull(cache.get("s", id, 7))
        assertNotNull(cache.get("s", id, 7))
        assertTrue(cache.remove("s", id, 7))
        assertNull(cache.get("s", id, 7))
        assertFalse(cache.remove("s", id, 7))
    }

    @Test
    fun scopesAreIsolated() = runTest {
        val cache = InMemorySkippedKeyCache(maxEntries = 10, ttlMillis = 1_000, nowMillis = { 0L })
        cache.putBounded("a", id, 1, mk(1))
        cache.putBounded("b", id, 1, mk(2))
        cache.clearScope("a")
        assertNull(cache.get("a", id, 1))
        assertNotNull(cache.get("b", id, 1))
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class SessionLockManagerTest {
    @Test
    fun serializesAccessPerKey() = runTest {
        val mgr = MutexSessionLockManager()
        var inside = 0
        var maxInside = 0
        coroutineScope {
            repeat(10) {
                launch {
                    mgr.withSessionLock("k", 60_000) {
                        inside++
                        maxInside = maxOf(maxInside, inside)
                        yield()
                        inside--
                    }
                }
            }
        }
        assertEquals(1, maxInside)
    }

    @Test
    fun timesOutWhileLockIsHeld() = runTest {
        val mgr = MutexSessionLockManager()
        val holder = launch { mgr.withSessionLock("k", 5_000) { delay(1_000) } }
        runCurrent()
        assertFailsWith<ProtocolError.OperationTimeout> { mgr.withSessionLock("k", 100) { } }
        holder.join()
        // след освобождаване ключалката е достъпна отново
        assertEquals(42, mgr.withSessionLock("k", 100) { 42 })
    }

    @Test
    fun differentKeysDoNotBlockEachOther() = runTest {
        val mgr = MutexSessionLockManager()
        val holder = launch { mgr.withSessionLock("a", 5_000) { delay(1_000) } }
        runCurrent()
        assertEquals(1, mgr.withSessionLock("b", 100) { 1 })
        holder.join()
    }
}
