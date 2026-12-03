package dev.starken.e2ee.protocol.storage

/**
 * Блокиращи операции в транзакция. Имената се валидират според [BlobKeys].
 */
public interface BlobTransaction {
    public fun get(table: String, key: String): ByteArray?

    public fun put(table: String, key: String, value: ByteArray)

    public fun delete(table: String, key: String)

    /** Всички записи, чийто ключ започва с [prefix], подредени по ключ. */
    public fun scan(table: String, prefix: String): List<BlobEntry>
}
