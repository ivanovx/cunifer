package dev.starken.e2ee.protocol.storage

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * In-memory implementation with copy-on-write transactions; intended for tests and development.
 */
public class InMemoryBlobStore : BlobStore {
    private val mutex = Mutex()
    private var tables = HashMap<String, HashMap<String, ByteArray>>()

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            val working = HashMap<String, HashMap<String, ByteArray>>()
            tables.forEach { (table, rows) -> working[table] = HashMap(rows) }
            val result = block(Tx(working))
            tables = working
            result
        }

    private class Tx(private val data: HashMap<String, HashMap<String, ByteArray>>) : BlobTransaction {
        override fun get(table: String, key: String): ByteArray? {
            check(table, key)
            return data[table]?.get(key)?.copyOf()
        }

        override fun put(table: String, key: String, value: ByteArray) {
            check(table, key)
            data.getOrPut(table) { HashMap() }[key] = value.copyOf()
        }

        override fun delete(table: String, key: String) {
            check(table, key)
            data[table]?.remove(key)
        }

        override fun scan(table: String, prefix: String): List<BlobEntry> {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidPrefix(prefix)) { "invalid key prefix" }
            val rows = data[table] ?: return emptyList()
            return rows.entries.filter { it.key.startsWith(prefix) }.sortedBy { it.key }.map { BlobEntry(it.key, it.value) }
        }

        private fun check(table: String, key: String) {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidKey(key)) { "invalid key" }
        }
    }
}
