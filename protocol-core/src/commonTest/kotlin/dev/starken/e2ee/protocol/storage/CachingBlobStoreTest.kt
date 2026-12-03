package dev.starken.e2ee.protocol.storage

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CachingBlobStoreTest {
    @Test
    fun openLoadsTheBackendState() = runTest {
        val backend = FakeBlobBackend(listOf(BlobRow("t", "a", byteArrayOf(1)), BlobRow("t", "b", byteArrayOf(2))))
        val store = CachingBlobStore.open(backend)
        assertContentEquals(byteArrayOf(1), store.transaction { it.get("t", "a") })
        assertEquals(listOf("a", "b"), store.transaction { tx -> tx.scan("t", "").map { it.key } })
    }

    @Test
    fun aTransactionIsOneAtomicBackendCommit() = runTest {
        val backend = FakeBlobBackend()
        val store = CachingBlobStore.open(backend)
        store.transaction {
            it.put("t", "a", byteArrayOf(1))
            it.put("t", "b", byteArrayOf(2))
            it.delete("t", "a")
        }
        assertEquals(1, backend.commits.size)
        assertEquals(listOf("a", "b"), backend.commits.single().map { it.key })
        assertNull(backend.commits.single().first().value)
        assertNull(backend.valueOf("t", "a"))
        assertContentEquals(byteArrayOf(2), backend.valueOf("t", "b"))
        assertContentEquals(byteArrayOf(2), store.transaction { it.get("t", "b") })
    }

    @Test
    fun aFailingCommitRollsTheMemoryBack() = runTest {
        val backend = FakeBlobBackend(listOf(BlobRow("t", "keep", byteArrayOf(1))))
        val store = CachingBlobStore.open(backend)
        backend.failNextCommit = true
        assertFailsWith<IllegalStateException> {
            store.transaction {
                it.put("t", "new", byteArrayOf(9))
                it.delete("t", "keep")
            }
        }
        assertContentEquals(byteArrayOf(1), store.transaction { it.get("t", "keep") })
        assertNull(store.transaction { it.get("t", "new") })
        assertContentEquals(byteArrayOf(1), backend.valueOf("t", "keep"))
    }

    @Test
    fun anExceptionInTheBlockNeverReachesTheBackend() = runTest {
        val backend = FakeBlobBackend()
        val store = CachingBlobStore.open(backend)
        assertFailsWith<IllegalStateException> {
            store.transaction {
                it.put("t", "a", byteArrayOf(1))
                error("boom")
            }
        }
        assertTrue(backend.commits.isEmpty())
        assertNull(store.transaction { it.get("t", "a") })
    }

    @Test
    fun readOnlyTransactionsDoNotCommit() = runTest {
        val backend = FakeBlobBackend(listOf(BlobRow("t", "a", byteArrayOf(1))))
        val store = CachingBlobStore.open(backend)
        store.transaction { it.get("t", "a") }
        store.transaction { tx -> tx.scan("t", "") }
        assertTrue(backend.commits.isEmpty())
    }

    @Test
    fun readsSeeTheirOwnWritesIncludingScans() = runTest {
        val backend = FakeBlobBackend(listOf(BlobRow("t", "ab|1", byteArrayOf(1)), BlobRow("t", "ab|2", byteArrayOf(2))))
        val store = CachingBlobStore.open(backend)
        val seen = store.transaction { tx ->
            tx.put("t", "ab|3", byteArrayOf(3))
            tx.delete("t", "ab|1")
            tx.put("other", "ab|9", byteArrayOf(9))
            tx.scan("t", "ab|").map { it.key }
        }
        assertEquals(listOf("ab|2", "ab|3"), seen)
        assertEquals(listOf("ab|2", "ab|3"), store.transaction { tx -> tx.scan("t", "ab|").map { it.key } })
    }

    @Test
    fun valuesAreCopiedAndNamesValidated() = runTest {
        val store = CachingBlobStore.open(FakeBlobBackend())
        val original = byteArrayOf(1, 2, 3)
        store.transaction { it.put("t", "a", original) }
        original[0] = 9
        assertContentEquals(byteArrayOf(1, 2, 3), store.transaction { it.get("t", "a") })
        assertFailsWith<IllegalArgumentException> { store.transaction { it.put("t", "has_underscore", byteArrayOf(1)) } }
        assertFailsWith<IllegalArgumentException> { store.transaction { it.put("Bad", "k", byteArrayOf(1)) } }
    }
}
