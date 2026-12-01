package dev.starken.e2ee.storage.sql

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/** Договорът на BlobStore, проверен срещу истински SQLite (в паметта). */
class SqlDelightBlobStoreTest {
    private val store = SqliteBlobStores.inMemory()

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
    fun tablesAreIsolated() = runTest {
        store.transaction {
            it.put("one", "k", byteArrayOf(1))
            it.put("two", "k", byteArrayOf(2))
        }
        assertContentEquals(byteArrayOf(1), store.transaction { it.get("one", "k") })
        assertContentEquals(byteArrayOf(2), store.transaction { it.get("two", "k") })
    }

    @Test
    fun prefixScanIsOrderedAndScoped() = runTest {
        store.transaction {
            listOf("ab|2", "ab|1", "ac|1", "b|1").forEach { k -> it.put("t", k, byteArrayOf(0)) }
            it.put("other", "ab|9", byteArrayOf(0))
        }
        assertEquals(listOf("ab|1", "ab|2"), store.transaction { tx -> tx.scan("t", "ab|").map { it.key } })
        assertEquals(listOf("ab|1", "ab|2", "ac|1", "b|1"), store.transaction { tx -> tx.scan("t", "").map { it.key } })
    }

    @Test
    fun anExceptionRollsEverythingBack() = runTest {
        store.transaction { it.put("t", "keep", byteArrayOf(1)) }
        assertFailsWith<IllegalStateException> {
            store.transaction {
                it.put("t", "new", byteArrayOf(9))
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
        assertFailsWith<IllegalArgumentException> { store.transaction { it.scan("t", "%") } }
    }

    @Test
    fun aFileDatabaseKeepsItsDataAcrossReopening() = runTest {
        val file = java.io.File.createTempFile("e2ee-test", ".db")
        file.deleteOnExit()
        SqliteBlobStores.file(file.absolutePath).transaction { it.put("t", "a", byteArrayOf(1, 2, 3)) }
        val reopened = SqliteBlobStores.file(file.absolutePath)
        assertContentEquals(byteArrayOf(1, 2, 3), reopened.transaction { it.get("t", "a") })
    }
}
