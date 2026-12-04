package dev.starken.e2ee.protocol

/**
 * Atomic commit for a newly accepted prekey message. Implementations must commit the ratchet record,
 * skipped keys, one-time prekey consumption, and accepted remote identity in one durable transaction.
 */
public interface TransactionalInboundSessionStore : TransactionalSessionStore {
    public suspend fun commitInbound(
        peer: PeerAddress,
        record: SessionRecord,
        skippedKeys: List<SkippedKeyPut>,
        preKeys: PreKeyStore,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int?,
        identities: IdentityKeyStore,
        remoteUserId: String,
        remoteIdentity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
        deliveryMessageId: String? = null,
        deliveryRequestDigest: ByteArray? = null,
        deliveryPlaintext: ByteArray? = null,
    ): TrustDecision
}
