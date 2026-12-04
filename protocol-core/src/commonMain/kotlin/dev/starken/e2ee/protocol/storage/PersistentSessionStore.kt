package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolDeliveryIds
import dev.starken.e2ee.protocol.ProtocolDeliveryStatus
import dev.starken.e2ee.protocol.SessionRecord
import dev.starken.e2ee.protocol.SkippedKeyPut
import dev.starken.e2ee.protocol.SkippedKeyRef
import dev.starken.e2ee.protocol.StoredProtocolDelivery
import dev.starken.e2ee.protocol.TransactionalDeliverySessionStore
import dev.starken.e2ee.protocol.TransactionalInboundSessionStore
import dev.starken.e2ee.protocol.IdentityKeyStore
import dev.starken.e2ee.protocol.IdentityPublicKeys
import dev.starken.e2ee.protocol.TrustDecision

/** Постоянен сесиен стор; [commit] записва сесията и пропуснатите ключове в ЕДНА транзакция. */
public class PersistentSessionStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val skipped: SkippedKeyTable,
    private val maxDeliveryPayloadBytes: Int,
) : TransactionalDeliverySessionStore {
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

    override suspend fun commitInbound(
        peer: PeerAddress,
        record: SessionRecord,
        skippedKeys: List<SkippedKeyPut>,
        preKeys: dev.starken.e2ee.protocol.PreKeyStore,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int?,
        identities: IdentityKeyStore,
        remoteUserId: String,
        remoteIdentity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
        deliveryMessageId: String?,
        deliveryRequestDigest: ByteArray?,
        deliveryPlaintext: ByteArray?,
    ): TrustDecision {
        validateDeliveryArguments(deliveryMessageId, deliveryRequestDigest, deliveryPlaintext)
        if (preKeys !is PersistentPreKeyStore || !preKeys.belongsTo(blobs) ||
            identities !is PersistentIdentityKeyStore || !identities.belongsTo(blobs)
        ) {
            throw ProtocolError.AtomicStorageRequired()
        }
        val localUserId = identities.getLocalAddress().userId
        return blobs.transaction { tx ->
            if (deliveryMessageId != null) {
                val existing = readDelivery(tx, Tables.INBOX, peer, deliveryMessageId)
                if (existing != null) {
                    try {
                        validateRetry(existing, deliveryRequestDigest!!)
                        if (existing.status == ProtocolDeliveryStatus.ACKNOWLEDGED) {
                            throw ProtocolError.DeliveryAlreadyAcknowledged()
                        }
                    } finally {
                        existing.wipe()
                    }
                    return@transaction identities.evaluateTrust(tx, remoteUserId, remoteIdentity)
                }
            }
            val trust = identities.evaluateTrust(tx, remoteUserId, remoteIdentity)
            if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (!preKeys.consumeOneTimePreKeys(tx, oneTimePreKeyId, oneTimeMlKemPreKeyId)) {
                throw ProtocolError.HandshakeFailed()
            }
            skipped.apply(tx, skippedKeys, emptyList())
            writeRecord(tx, peer, record)
            if (remoteUserId != localUserId && trust != TrustDecision.TRUSTED) {
                identities.recordIdentity(tx, remoteUserId, remoteIdentity)
            }
            if (deliveryMessageId != null) {
                writeDelivery(
                    tx,
                    Tables.INBOX,
                    peer,
                    deliveryMessageId,
                    deliveryRequestDigest!!,
                    deliveryPlaintext!!,
                    ProtocolDeliveryStatus.PENDING,
                )
            }
            trust
        }
    }

    override suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return blobs.transaction { tx -> readDelivery(tx, Tables.OUTBOX, peer, messageId) }
    }

    override suspend fun commitOutgoing(
        peer: PeerAddress,
        record: SessionRecord,
        messageId: String,
        requestDigest: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        validateDeliveryInput(messageId, requestDigest, ciphertext)
        return blobs.transaction { tx ->
            val existing = readDelivery(tx, Tables.OUTBOX, peer, messageId)
            if (existing != null) {
                val storedPayload = try {
                    validateRetry(existing, requestDigest)
                    if (existing.status == ProtocolDeliveryStatus.ACKNOWLEDGED) {
                        throw ProtocolError.DeliveryAlreadyAcknowledged()
                    }
                    existing.payload ?: throw ProtocolError.StorageError()
                } finally {
                    existing.wipe()
                }
                return@transaction storedPayload
            }
            writeRecord(tx, peer, record)
            writeDelivery(
                tx,
                Tables.OUTBOX,
                peer,
                messageId,
                requestDigest,
                ciphertext,
                ProtocolDeliveryStatus.PENDING,
            )
            ciphertext.copyOf()
        }
    }

    override suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String) {
        updateDeliveryStatus(Tables.OUTBOX, peer, messageId, ProtocolDeliveryStatus.ACKNOWLEDGED)
    }

    override suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String) {
        forgetAcknowledged(Tables.OUTBOX, peer, messageId)
    }

    override suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return blobs.transaction { tx -> readDelivery(tx, Tables.INBOX, peer, messageId) }
    }

    override suspend fun commitIncoming(
        peer: PeerAddress,
        record: SessionRecord?,
        skippedKeys: List<SkippedKeyPut>,
        removedSkippedKeys: List<SkippedKeyRef>,
        messageId: String,
        requestDigest: ByteArray,
        plaintext: ByteArray,
    ) {
        validateDeliveryInput(messageId, requestDigest, plaintext)
        blobs.transaction { tx ->
            val existing = readDelivery(tx, Tables.INBOX, peer, messageId)
            if (existing != null) {
                try {
                    validateRetry(existing, requestDigest)
                    if (existing.status == ProtocolDeliveryStatus.ACKNOWLEDGED) {
                        throw ProtocolError.DeliveryAlreadyAcknowledged()
                    }
                } finally {
                    existing.wipe()
                }
                return@transaction
            }
            skipped.apply(tx, skippedKeys, removedSkippedKeys)
            if (record != null) writeRecord(tx, peer, record)
            writeDelivery(
                tx,
                Tables.INBOX,
                peer,
                messageId,
                requestDigest,
                plaintext,
                ProtocolDeliveryStatus.PENDING,
            )
        }
    }

    override suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String) {
        updateDeliveryStatus(Tables.INBOX, peer, messageId, ProtocolDeliveryStatus.ACKNOWLEDGED)
    }

    override suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String) {
        forgetAcknowledged(Tables.INBOX, peer, messageId)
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

    private suspend fun updateDeliveryStatus(
        table: String,
        peer: PeerAddress,
        messageId: String,
        status: ProtocolDeliveryStatus,
    ) {
        ProtocolDeliveryIds.validate(messageId)
        blobs.transaction { tx ->
            val current = readDelivery(tx, table, peer, messageId)
                ?: throw ProtocolError.DeliveryNotFound()
            try {
                if (current.status == ProtocolDeliveryStatus.PENDING) {
                    val digest = current.requestDigest
                    try {
                        writeDelivery(tx, table, peer, messageId, digest, null, status)
                    } finally {
                        digest.fill(0)
                    }
                }
            } finally {
                current.wipe()
            }
        }
    }

    private suspend fun forgetAcknowledged(table: String, peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        blobs.transaction { tx ->
            val current = readDelivery(tx, table, peer, messageId)
                ?: throw ProtocolError.DeliveryNotFound()
            try {
                if (current.status != ProtocolDeliveryStatus.ACKNOWLEDGED) {
                    throw ProtocolError.DeliveryPending()
                }
                tx.delete(table, StoreKeys.delivery(peer, messageId))
            } finally {
                current.wipe()
            }
        }
    }

    private fun readDelivery(
        tx: BlobTransaction,
        table: String,
        peer: PeerAddress,
        messageId: String,
    ): StoredProtocolDelivery? {
        val key = StoreKeys.delivery(peer, messageId)
        val sealed = tx.get(table, key) ?: return null
        val plaintext = protector.openFrom(table, key, sealed)
        try {
            return decoding {
                val reader = BinaryReader(plaintext)
                if (reader.u8() != DELIVERY_RECORD_VERSION) throw ProtocolError.StorageError()
                val status = when (reader.u8()) {
                    DELIVERY_PENDING -> ProtocolDeliveryStatus.PENDING
                    DELIVERY_ACKNOWLEDGED -> ProtocolDeliveryStatus.ACKNOWLEDGED
                    else -> throw ProtocolError.StorageError()
                }
                val digest = reader.bytes(StoredProtocolDelivery.REQUEST_DIGEST_SIZE)
                val payload = reader.lengthPrefixed(maxDeliveryPayloadBytes)
                reader.requireFullyConsumed()
                try {
                    if (status == ProtocolDeliveryStatus.ACKNOWLEDGED && payload.isNotEmpty()) {
                        throw ProtocolError.StorageError()
                    }
                    StoredProtocolDelivery(
                        status,
                        digest,
                        payload.takeIf { status == ProtocolDeliveryStatus.PENDING },
                    )
                } finally {
                    digest.fill(0)
                    payload.fill(0)
                }
            }
        } finally {
            plaintext.fill(0)
        }
    }

    private fun writeDelivery(
        tx: BlobTransaction,
        table: String,
        peer: PeerAddress,
        messageId: String,
        requestDigest: ByteArray,
        payload: ByteArray?,
        status: ProtocolDeliveryStatus,
    ) {
        validateDeliveryInput(messageId, requestDigest, payload ?: ByteArray(0))
        require((status == ProtocolDeliveryStatus.PENDING) == (payload != null))
        val key = StoreKeys.delivery(peer, messageId)
        val writer = BinaryWriter(2 + requestDigest.size + 4 + (payload?.size ?: 0))
        try {
            writer.u8(DELIVERY_RECORD_VERSION)
            writer.u8(if (status == ProtocolDeliveryStatus.PENDING) DELIVERY_PENDING else DELIVERY_ACKNOWLEDGED)
            writer.bytes(requestDigest)
            writer.lengthPrefixed(payload ?: ByteArray(0))
            val plaintext = writer.toByteArray()
            try {
                tx.put(table, key, protector.sealTo(table, key, plaintext))
            } finally {
                plaintext.fill(0)
            }
        } finally {
            writer.wipe()
        }
    }

    private fun validateDeliveryArguments(messageId: String?, digest: ByteArray?, payload: ByteArray?) {
        if (messageId == null && digest == null && payload == null) return
        if (messageId == null || digest == null || payload == null) {
            throw ProtocolError.MalformedPacket()
        }
        validateDeliveryInput(messageId, digest, payload)
    }

    private fun validateDeliveryInput(messageId: String, digest: ByteArray, payload: ByteArray) {
        ProtocolDeliveryIds.validate(messageId)
        require(digest.size == StoredProtocolDelivery.REQUEST_DIGEST_SIZE) {
            "request digest must be ${StoredProtocolDelivery.REQUEST_DIGEST_SIZE} bytes"
        }
        require(payload.size <= maxDeliveryPayloadBytes) {
            "delivery payload exceeds configured packet limit"
        }
    }

    private fun validateRetry(existing: StoredProtocolDelivery, requestDigest: ByteArray) {
        val storedDigest = existing.requestDigest
        try {
            if (!storedDigest.contentEquals(requestDigest)) throw ProtocolError.DeliveryIdConflict()
        } finally {
            storedDigest.fill(0)
        }
    }

    private companion object {
        const val DELIVERY_RECORD_VERSION = 1
        const val DELIVERY_PENDING = 0
        const val DELIVERY_ACKNOWLEDGED = 1
    }
}
