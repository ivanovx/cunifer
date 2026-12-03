package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.SessionRecord
import dev.starken.e2ee.protocol.SkippedKeyPut
import dev.starken.e2ee.protocol.SkippedKeyRef
import dev.starken.e2ee.protocol.TransactionalSessionStore

/** Постоянен сесиен стор; [commit] записва сесията и пропуснатите ключове в ЕДНА транзакция. */
public class PersistentSessionStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val skipped: SkippedKeyTable,
) : TransactionalSessionStore {
    override suspend fun load(peer: PeerAddress): SessionRecord? =
        blobs.transaction { tx -> readRecord(tx, peer) }

    override suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord) {
        blobs.transaction { tx -> writeRecord(tx, peer, record) }
    }

    override suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord?,
        put: List<SkippedKeyPut>,
        remove: List<SkippedKeyRef>,
    ) {
        blobs.transaction { tx ->
            skipped.apply(tx, put, remove)
            if (record != null) writeRecord(tx, peer, record)
        }
    }

    /** Изтрива сесиите към peer и пропуснатите им ключове; работи и при повреден запис (не блокира почистването). */
    override suspend fun remove(peer: PeerAddress) {
        blobs.transaction { tx ->
            val record = try {
                readRecord(tx, peer)
            } catch (e: ProtocolError.StorageError) {
                null
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { skipped.clearScope(tx, it.sessionId) }
                } finally {
                    record.close()
                }
            }
            val key = StoreKeys.peer(peer)
            tx.delete(Tables.SESSIONS, key)
            tx.delete(Tables.SESSION_INDEX, key)
        }
    }

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? =
        blobs.transaction { tx ->
            tx.get(Tables.SESSION_INDEX, StoreKeys.peer(peer))?.let { raw ->
                decoding { BinaryReader(raw).u32().toInt() }
            }
        }

    override suspend fun deleteSession(peer: PeerAddress) {
        remove(peer)
    }

    private fun readRecord(tx: BlobTransaction, peer: PeerAddress): SessionRecord? {
        val key = StoreKeys.peer(peer)
        val sealed = tx.get(Tables.SESSIONS, key) ?: return null
        val plaintext = protector.openFrom(Tables.SESSIONS, key, sealed)
        try {
            return StateCodec.decodeSessionRecord(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun writeRecord(tx: BlobTransaction, peer: PeerAddress, record: SessionRecord) {
        val key = StoreKeys.peer(peer)
        tx.put(Tables.SESSIONS, key, protector.sealTo(Tables.SESSIONS, key, StateCodec.encodeSessionRecord(record)))
        tx.put(Tables.SESSION_INDEX, key, Bytes.u32be(record.current.remoteRegistrationId))
    }
}
