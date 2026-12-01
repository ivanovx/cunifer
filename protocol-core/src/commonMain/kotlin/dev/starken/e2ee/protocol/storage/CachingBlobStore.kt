package dev.starken.e2ee.protocol.storage

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class BlobRow(public val table: String, public val key: String, value: ByteArray) {
    private val valueBytes: ByteArray = value.copyOf()

    public val value: ByteArray get() = valueBytes.copyOf()
}

/** [value] = null означава изтриване. */
public class BlobChange(public val table: String, public val key: String, value: ByteArray?) {
    private val valueBytes: ByteArray? = value?.copyOf()

    public val value: ByteArray? get() = valueBytes?.copyOf()
}

/**
 * Асинхронен трайен слой под [CachingBlobStore] (напр. IndexedDB в браузъра, където няма синхронен достъп).
 * [commit] ТРЯБВА да е атомарен: или всички промени, или нито една.
 */
public interface BlobBackend {
    public suspend fun loadAll(): List<BlobRow>

    public suspend fun commit(changes: List<BlobChange>)
}

/**
 * [BlobStore] с пълно копие в паметта върху асинхронен [BlobBackend]. Транзакцията изпълнява [BlobStore.transaction]
 * блока СИНХРОННО върху паметта (така SQL-подобният блокиращ договор важи и за браузъра), после записва промените
 * в backend-а с ЕДИН атомарен commit. Ако commit-ът се провали, паметта не се променя (rollback).
 *
 * Подходящ за състояние, което се побира в паметта (сесии, prekeys — малки). ВАЖНО: backend-ът трябва да осигури
 * ЕДИН писател (в браузъра — Web Lock между табовете), иначе два процеса биха си презаписвали състоянието.
 */
public class CachingBlobStore private constructor(
    private val backend: BlobBackend,
    private val cache: HashMap<String, HashMap<String, ByteArray>>,
) : BlobStore {
    private val mutex = Mutex()

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            val overlay = Overlay(cache)
            val result = block(overlay)
            val changes = overlay.changes()
            if (changes.isNotEmpty()) backend.commit(changes) // при грешка нищо не е приложено в паметта
            overlay.applyTo(cache)
            result
        }

    private class Overlay(private val base: Map<String, Map<String, ByteArray>>) : BlobTransaction {
        // "таблица/ключ" -> стойност или null (изтриване); '/' не може да е в имена на таблици и ключове
        private val writes = LinkedHashMap<String, ByteArray?>()

        override fun get(table: String, key: String): ByteArray? {
            check(table, key)
            val composite = "$table/$key"
            if (composite in writes) return writes[composite]?.copyOf()
            return base[table]?.get(key)?.copyOf()
        }

        override fun put(table: String, key: String, value: ByteArray) {
            check(table, key)
            writes["$table/$key"] = value.copyOf()
        }

        override fun delete(table: String, key: String) {
            check(table, key)
            writes["$table/$key"] = null
        }

        override fun scan(table: String, prefix: String): List<BlobEntry> {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidPrefix(prefix)) { "invalid key prefix" }
            val merged = HashMap<String, ByteArray>()
            base[table]?.forEach { (k, v) -> if (k.startsWith(prefix)) merged[k] = v }
            val tablePrefix = "$table/"
            for ((composite, value) in writes) {
                if (!composite.startsWith(tablePrefix)) continue
                val key = composite.substring(tablePrefix.length)
                if (!key.startsWith(prefix)) continue
                if (value == null) merged.remove(key) else merged[key] = value
            }
            return merged.entries.sortedBy { it.key }.map { BlobEntry(it.key, it.value) }
        }

        fun changes(): List<BlobChange> =
            writes.map { (composite, value) ->
                val separator = composite.indexOf('/')
                BlobChange(composite.substring(0, separator), composite.substring(separator + 1), value)
            }

        fun applyTo(cache: HashMap<String, HashMap<String, ByteArray>>) {
            for ((composite, value) in writes) {
                val separator = composite.indexOf('/')
                val table = composite.substring(0, separator)
                val key = composite.substring(separator + 1)
                if (value == null) cache[table]?.remove(key) else cache.getOrPut(table) { HashMap() }[key] = value
            }
        }

        private fun check(table: String, key: String) {
            require(BlobKeys.isValidTable(table)) { "invalid table name" }
            require(BlobKeys.isValidKey(key)) { "invalid key" }
        }
    }

    public companion object {
        /** Зарежда цялото състояние от [backend] в паметта. */
        public suspend fun open(backend: BlobBackend): CachingBlobStore {
            val cache = HashMap<String, HashMap<String, ByteArray>>()
            for (row in backend.loadAll()) {
                require(BlobKeys.isValidTable(row.table) && BlobKeys.isValidKey(row.key)) { "backend returned an invalid name" }
                cache.getOrPut(row.table) { HashMap() }[row.key] = row.value
            }
            return CachingBlobStore(backend, cache)
        }
    }
}
