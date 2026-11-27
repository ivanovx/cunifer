package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.TimeSource

/**
 * Ограничен кеш за ключове на пропуснати/пренаредени съобщения.
 *
 * Отклонение от spec: вместо `getAndRemove` има [get] + [remove]. Ключът се изтрива едва след
 * УСПЕШЕН AEAD decrypt; иначе фалшифициран пакет с известен counter би "изгорил" истинския ключ
 * (загуба на съобщение / DoS).
 */
public interface SkippedKeyCache {
    /** Връща КОПИЕ на ключа (или null); не го премахва. */
    public suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes?

    public suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean

    /** Записва КОПИЕ на [messageKey]; при препълване изважда най-старите, просрочените се чистят. */
    public suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes)

    public suspend fun clearScope(scopeId: String)
}

internal object MonotonicClock {
    private val start = TimeSource.Monotonic.markNow()

    fun nowMillis(): Long = start.elapsedNow().inWholeMilliseconds
}

/** In-memory реализация. Еднакъв TTL => редът на вмъкване е и ред на изтичане (чистене от началото, O(1) амортизирано). */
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
                val it = entries.entries.iterator()
                val oldest = it.next()
                it.remove()
                oldest.value.key.wipe()
            }
            entries[id] = Entry(messageKey.copy(), nowMillis() + ttlMillis)
        }
    }

    override suspend fun clearScope(scopeId: String) {
        mutex.withLock {
            val prefix = scopePrefix(scopeId)
            val it = entries.entries.iterator()
            while (it.hasNext()) {
                val e = it.next()
                if (e.key.startsWith(prefix)) {
                    e.value.key.wipe()
                    it.remove()
                }
            }
        }
    }

    private fun purgeExpired() {
        val now = nowMillis()
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (e.value.expiresAt > now) break
            e.value.key.wipe()
            it.remove()
        }
    }

    private fun scopePrefix(scopeId: String) = "${scopeId.length}:$scopeId|"

    private fun idOf(scopeId: String, keyId: ByteArray, counter: Long) =
        scopePrefix(scopeId) + keyId.toHexString() + "|" + counter
}
