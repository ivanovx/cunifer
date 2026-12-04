package dev.starken.e2ee.protocol

/**
 * Adds durable, idempotent inbox/outbox payloads to the atomic protocol-state contract.
 *
 * IDs are scoped to a peer and must be unique for each application message. Implementations atomically commit
 * the ratchet state and ciphertext/plaintext. Acknowledgement removes the payload but keeps an ID tombstone until
 * explicitly forgotten, so retries cannot advance the ratchet a second time.
 */
public interface TransactionalDeliverySessionStore : TransactionalInboundSessionStore {
    public suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery?

    /** Returns the canonical ciphertext, including the already-committed value when a same-ID retry races. */
    public suspend fun commitOutgoing(
        peer: PeerAddress,
        record: SessionRecord,
        messageId: String,
        requestDigest: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray

    public suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String)

    public suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String)

    public suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery?

    public suspend fun commitIncoming(
        peer: PeerAddress,
        record: SessionRecord?,
        skippedKeys: List<SkippedKeyPut>,
        removedSkippedKeys: List<SkippedKeyRef>,
        messageId: String,
        requestDigest: ByteArray,
        plaintext: ByteArray,
    )

    public suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String)

    public suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String)
}
