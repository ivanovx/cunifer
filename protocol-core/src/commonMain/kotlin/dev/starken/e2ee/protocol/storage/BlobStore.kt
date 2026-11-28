package dev.starken.e2ee.protocol.storage

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class BlobEntry(public val key: String, value: ByteArray) {
    private val valueBytes: ByteArray = value.copyOf()

    public val value: ByteArray get() = valueBytes.copyOf()
}

/**
 * Операции вътре в една транзакция. Блокиращи по замисъл (SQL драйверите са такива); конкурентността и
 * атомарността се осигуряват от [BlobStore.transaction].
 *
 * Договор за имената (важи за всяка имплементация, [BlobKeys]):
 *  - таблица: `[a-z_]{1,64}`;
 *  - ключ: `[a-z0-9.|:-]{1,512}` (без `_` и `%`, за да са безопасни за SQL `LIKE` префикс заявки).
 */
public interface BlobTransaction {
    public fun get(table: String, key: String): ByteArray?

    public fun put(table: String, key: String, value: ByteArray)

    public fun delete(table: String, key: String)

    /** Всички записи, чийто ключ започва с [prefix] (празен префикс = цялата таблица), подредени по ключ. */
    public fun scan(table: String, prefix: String): List<BlobEntry>
}

/**
 * Минималният транзакционен key-value слой, върху който стоят всички постоянни стореве. Имплементации:
 * [InMemoryBlobStore] (тестове/разработка) и SQLite през SQLDelight (модул `:storage-sqldelight`).
 */
public interface BlobStore {
    /**
     * Изпълнява [block] атомарно и изолирано: ако завърши — всичките му записи се прилагат; ако хвърли изключение —
     * нито един (rollback), изключението се разпространява. Транзакциите се сериализират.
     */
    public suspend fun <T> transaction(block: (BlobTransaction) -> T): T
}

public object BlobKeys {
    public fun isValidTable(name: String): Boolean = name.length in 1..64 && name.all { it in 'a'..'z' || it == '_' }

    public fun isValidKey(key: String): Boolean = key.length in 1..512 && key.all(::isKeyChar)

    public fun isValidPrefix(prefix: String): Boolean = prefix.length <= 512 && prefix.all(::isKeyChar)

    private fun isKeyChar(c: Char): Boolean = c in 'a'..'z' || c in '0'..'9' || c == '.' || c == '|' || c == ':' || c == '-'
}

/**
 * Реализация в паметта със същите гаранции (транзакция = работно копие, което се приема само при успех).
 * Копира O(размер) на транзакция — за тестове и разработка, не за продукция.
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
