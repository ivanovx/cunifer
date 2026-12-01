package dev.starken.e2ee.storage.sql

import dev.starken.e2ee.protocol.storage.BlobEntry
import dev.starken.e2ee.protocol.storage.BlobKeys
import dev.starken.e2ee.protocol.storage.BlobStore
import dev.starken.e2ee.protocol.storage.BlobTransaction
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * [BlobStore] върху SQLite през SQLDelight. Транзакциите се сериализират с [Mutex] и се изпълняват върху нишката на
 * извикващия (SQL драйверите са блокиращи) — вика се от IO диспечер. Изключение вътре в блока => rollback.
 */
public class SqlDelightBlobStore(private val database: BlobDatabase) : BlobStore {
    private val mutex = Mutex()

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            database.transactionWithResult { block(Tx(database.kvQueries)) }
        }

    private class Tx(private val queries: KvQueries) : BlobTransaction {
        override fun get(table: String, key: String): ByteArray? {
            check(table, key)
            return queries.selectValue(table, key).executeAsOneOrNull()
        }

        override fun put(table: String, key: String, value: ByteArray) {
            check(table, key)
            queries.upsert(table, key, value)
        }

        override fun delete(table: String, key: String) {
            check(table, key)
            queries.deleteKey(table, key)
        }

        override fun scan(table: String, prefix: String): List<BlobEntry> {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidPrefix(prefix)) { "invalid key prefix" }
            return queries.selectByPrefix(table, prefix) { k, v -> BlobEntry(k, v) }.executeAsList()
        }

        private fun check(table: String, key: String) {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidKey(key)) { "invalid key" }
        }
    }
}
