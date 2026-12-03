package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.SkippedKeyCache
import dev.starken.e2ee.protocol.SkippedKeyPut

/** Постоянен кеш за пропуснати ключове (ограничен размер + TTL по стенен часовник). */
public class PersistentSkippedKeyCache internal constructor(
    private val blobs: BlobStore,
    private val table: SkippedKeyTable,
) : SkippedKeyCache {
    override suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes? =
        blobs.transaction { tx -> table.get(tx, scopeId, keyId, counter) }

    override suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean =
        blobs.transaction { tx -> table.remove(tx, scopeId, keyId, counter) }

    override suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes) {
        blobs.transaction { tx -> table.apply(tx, listOf(SkippedKeyPut(scopeId, keyId, counter, messageKey)), emptyList()) }
    }

    override suspend fun clearScope(scopeId: String) {
        blobs.transaction { tx -> table.clearScope(tx, scopeId) }
    }
}
