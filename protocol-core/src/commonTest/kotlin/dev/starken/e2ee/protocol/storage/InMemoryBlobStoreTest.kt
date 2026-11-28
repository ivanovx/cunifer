package dev.starken.e2ee.protocol.storage

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class InMemoryBlobStoreTest {
    private val store = InMemoryBlobStore()

    @Test
    fun putGetOverwriteDelete() = runTest {
        store.transaction { it.put("t", "a", byteArrayOf(1)) }
        assertContentEquals(byteArrayOf(1), store.transaction { it.get("t", "a") })
        store.transaction { it.put("t", "a", byteArrayOf(2)) }
        assertContentEquals(byteArrayOf(2), store.transaction { it.get("t", "a") })
        store.transaction { it.delete("t", "a") }
        assertNull(store.transaction { it.get("t", "a") })
    }

    @Test
    fun valuesAreCopiedOnTheWayInAndOut() = runTest {
        val original = byteArrayOf(1, 2, 3)
        store.transaction { it.put("t", "a", original) }
        original[0] = 9
        val read = store.transaction { it.get("t", "a") }!!
        read[1] = 9
        assertContentEquals(byteArrayOf(1, 2, 3), store.transaction { it.get("t", "a") })
    }

    @Test
    fun prefixScanIsOrderedAndScoped() = runTest {
        store.transaction {
            listOf("ab|2", "ab|1", "ac|1", "b|1").forEach { k -> it.put("t", k, byteArrayOf(0)) }
            it.put("other", "ab|9", byteArrayOf(0))
        }
        assertEquals(listOf("ab|1", "ab|2"), store.transaction { tx -> tx.scan("t", "ab|").map { it.key } })
        assertEquals(4, store.transaction { tx -> tx.scan("t", "").size })
    }

    @Test
    fun anExceptionRollsEverythingBackAndReadsSeeTheirOwnWrites() = runTest {
        store.transaction { it.put("t", "keep", byteArrayOf(1)) }
        assertFailsWith<IllegalStateException> {
            store.transaction {
                it.put("t", "new", byteArrayOf(9))
                assertContentEquals(byteArrayOf(9), it.get("t", "new")) // чете собствените си записи
                it.delete("t", "keep")
                error("boom")
            }
        }
        assertContentEquals(byteArrayOf(1), store.transaction { it.get("t", "keep") })
        assertNull(store.transaction { it.get("t", "new") })
    }

    @Test
    fun invalidNamesAreRejected() = runTest {
        assertFailsWith<IllegalArgumentException> { store.transaction { it.put("t", "has_underscore", byteArrayOf(1)) } }
        assertFailsWith<IllegalArgumentException> { store.transaction { it.put("Bad", "k", byteArrayOf(1)) } }
        assertFailsWith<IllegalArgumentException> { store.transaction { it.put("t", "", byteArrayOf(1)) } }
        assertFailsWith<IllegalArgumentException> { store.transaction { it.scan("t", "%") } }
    }
}
