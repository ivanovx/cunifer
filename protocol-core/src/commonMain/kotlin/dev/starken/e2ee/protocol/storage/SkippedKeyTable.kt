package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.SkippedKeyPut
import dev.starken.e2ee.protocol.SkippedKeyRef

/** Таблица на пропуснатите ключове; общa за [PersistentSkippedKeyCache] и атомарния commit на сесиите. */
internal class SkippedKeyTable(
    private val protector: AtRestProtector,
    private val maxEntries: Int,
    private val ttlMillis: Long,
    private val nowMillis: () -> Long,
) {
    private class Meta(val expiresAt: Long, val seq: Long)

    fun get(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): SecretBytes? {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val raw = tx.get(Tables.SKIPPED, key) ?: return null
        val meta = meta(raw)
        if (meta.expiresAt <= nowMillis()) {
            tx.delete(Tables.SKIPPED, key)
            return null
        }
        return SecretBytes.adopt(protector.openFrom(Tables.SKIPPED, key, raw.copyOfRange(HEADER, raw.size)))
    }

    fun remove(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): Boolean {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val existed = tx.get(Tables.SKIPPED, key) != null
        tx.delete(Tables.SKIPPED, key)
        return existed
    }

    fun clearScope(tx: BlobTransaction, scope: String) {
        tx.scan(Tables.SKIPPED, StoreKeys.skippedScopePrefix(scope)).forEach { tx.delete(Tables.SKIPPED, it.key) }
    }

    /** Първо премахва, после добавя; изселването (изтекли, после най-стари) става ЕДИН път на транзакция. */
    fun apply(tx: BlobTransaction, puts: List<SkippedKeyPut>, removes: List<SkippedKeyRef>) {
        for (r in removes) tx.delete(Tables.SKIPPED, StoreKeys.skipped(r.scopeId, r.keyId, r.counter))
        if (puts.isEmpty()) return

        val now = nowMillis()
        val live = LinkedHashMap<String, Long>()
        for (entry in tx.scan(Tables.SKIPPED, "")) {
            val meta = meta(entry.value)
            if (meta.expiresAt <= now) tx.delete(Tables.SKIPPED, entry.key) else live[entry.key] = meta.seq
        }

        var seq = readSeq(tx)
        for (p in puts) {
            val key = StoreKeys.skipped(p.scopeId, p.keyId, p.counter)
            val sealed = p.messageKey.withBytes { protector.seal(it, StoreKeys.context(Tables.SKIPPED, key)) }
            val w = BinaryWriter(HEADER + sealed.size)
            w.u64(now + ttlMillis)
            w.u64(seq)
            w.bytes(sealed)
            tx.put(Tables.SKIPPED, key, w.toByteArray())
            live.remove(key)
            live[key] = seq
            seq++
        }
        writeSeq(tx, seq)

        var excess = live.size - maxEntries
        if (excess > 0) {
            for ((key, _) in live.entries.sortedBy { it.value }) {
                if (excess <= 0) break
                tx.delete(Tables.SKIPPED, key)
                excess--
            }
        }
    }

    private fun meta(raw: ByteArray): Meta =
        decoding {
            val r = BinaryReader(raw)
            Meta(r.u64(), r.u64())
        }

    private fun readSeq(tx: BlobTransaction): Long =
        tx.get(Tables.META, SEQ_KEY)?.let { decoding { BinaryReader(it).u64() } } ?: 0L

    private fun writeSeq(tx: BlobTransaction, seq: Long) {
        val w = BinaryWriter(8)
        w.u64(seq)
        tx.put(Tables.META, SEQ_KEY, w.toByteArray())
    }

    private companion object {
        const val HEADER = 16
        const val SEQ_KEY = "skipped-seq"
    }
}
