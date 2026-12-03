package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** In-memory реализация. Еднакъв TTL прави реда на вмъкване и ред на изтичане. */
public class InMemorySkippedKeyCache(
    private val maxEntries: Int,
    private val ttlMillis: Long,
    private val nowMillis: () -> Long = MonotonicClock::nowMillis,
) : SkippedKeyCache {
    public constructor(limits: ProtocolLimits, nowMillis: () -> Long = MonotonicClock::nowMillis) :
        this(limits.maxCachedSkippedKeys, limits.skippedKeyTtlMillis, nowMillis)

    private class Entry(val key: SecretBytes, val expiresAt: Long)

    private val mutex = Mutex()
    private val entries = LinkedHashMap<String, Entry>()

    init {
        require(maxEntries >= 1 && ttlMillis >= 1)
    }

    override suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes? =
        mutex.withLock {
            purgeExpired()
            entries[idOf(scopeId, keyId, counter)]?.key?.copy()
        }

    override suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean =
        mutex.withLock {
            val removed = entries.remove(idOf(scopeId, keyId, counter))
            removed?.key?.wipe()
            removed != null
        }

    override suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes) {
        mutex.withLock {
            purgeExpired()
            val id = idOf(scopeId, keyId, counter)
            entries.remove(id)?.key?.wipe()
            while (entries.size >= maxEntries) {
                val iterator = entries.entries.iterator()
                val oldest = iterator.next()
                iterator.remove()
                oldest.value.key.wipe()
            }
            entries[id] = Entry(messageKey.copy(), nowMillis() + ttlMillis)
        }
    }

    override suspend fun clearScope(scopeId: String) {
        mutex.withLock {
            val prefix = scopePrefix(scopeId)
            val iterator = entries.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.key.startsWith(prefix)) {
                    entry.value.key.wipe()
                    iterator.remove()
                }
            }
        }
    }

    private fun purgeExpired() {
        val now = nowMillis()
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (entry.value.expiresAt > now) break
            entry.value.key.wipe()
            iterator.remove()
        }
    }

    private fun scopePrefix(scopeId: String) = "${scopeId.length}:$scopeId|"

    private fun idOf(scopeId: String, keyId: ByteArray, counter: Long) =
        scopePrefix(scopeId) + keyId.toHexString() + "|" + counter
}
