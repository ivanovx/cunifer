@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.storage.idb

import dev.starken.e2ee.protocol.ProtocolError
import kotlinx.coroutines.test.runTest
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private fun browserApisAvailable(): Boolean =
    js("typeof indexedDB !== 'undefined' && typeof navigator !== 'undefined' && !!navigator.locks")

private fun uniqueDatabaseName(): String = js("'starken-e2ee-test-' + Date.now() + '-' + Math.random()")

class IndexedDbBlobStoreBrowserTest {
    @Test
    fun persistsDataAndReleasesExclusiveLockOnClose() = runTest {
        if (!browserApisAvailable()) return@runTest

        val name = uniqueDatabaseName()
        val first = openBrowserBlobStore(name)
        first.transaction { transaction ->
            transaction.put("meta", "browser-test", byteArrayOf(1, 2, 3))
        }

        var secondWriterOpened = false
        try {
            val competing = openBrowserBlobStore(name)
            secondWriterOpened = true
            competing.close()
        } catch (_: ProtocolError.StorageError) {
        }
        assertFalse(secondWriterOpened)

        first.close()
        first.close()

        var closedStoreRejectedTransactions = false
        try {
            first.transaction { transaction ->
                transaction.put("meta", "after-close", byteArrayOf(4))
            }
        } catch (_: ProtocolError.StorageError) {
            closedStoreRejectedTransactions = true
        }
        assertTrue(closedStoreRejectedTransactions)

        val reopened = openBrowserBlobStore(name)
        try {
            assertContentEquals(
                byteArrayOf(1, 2, 3),
                reopened.transaction { transaction -> transaction.get("meta", "browser-test") },
            )
            assertFalse(
                reopened.transaction { transaction -> transaction.get("meta", "after-close") != null },
            )
        } finally {
            reopened.close()
        }
    }

    @Test
    fun failedStoreTransactionDoesNotPersistItsWrites() = runTest {
        if (!browserApisAvailable()) return@runTest

        val name = uniqueDatabaseName()
        val store = openBrowserBlobStore(name)
        try {
            val failed = try {
                store.transaction { transaction ->
                    transaction.put("meta", "aborted", byteArrayOf(5))
                    throw IllegalStateException("abort transaction")
                }
                false
            } catch (_: IllegalStateException) {
                true
            }
            assertTrue(failed)
        } finally {
            store.close()
        }

        val reopened = openBrowserBlobStore(name)
        try {
            assertFalse(reopened.transaction { transaction -> transaction.get("meta", "aborted") != null })
        } finally {
            reopened.close()
        }
    }
}
