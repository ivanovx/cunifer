package dev.starken.e2ee.protocol

/**
 * Хранилище за идентичности. Доверието е по потребител ([userId]), не по устройство. [evaluateTrust] не променя
 * състояние; запис става само чрез [recordIdentity], след успешен handshake или изрично приемане.
 */
public interface IdentityKeyStore {
    /** Адресът на ТОВА устройство (userId е общ за устройствата на потребителя). */
    public suspend fun getLocalAddress(): PeerAddress

    public suspend fun getLocalIdentity(): IdentityKeyPair

    /** Различен за всяко устройство. */
    public suspend fun getRegistrationId(): Int

    public suspend fun evaluateTrust(userId: String, identity: IdentityPublicKeys): TrustDecision

    /** Не може да презапише идентичността на собствения акаунт ([IllegalArgumentException]). */
    public suspend fun recordIdentity(userId: String, identity: IdentityPublicKeys)

    /**
     * Atomically checks trust and records an accepted identity. Implementations must serialize this by userId;
     * a caller-side evaluate-then-record sequence is not sufficient for concurrent device handshakes.
     */
    public suspend fun recordIdentityIfAccepted(
        userId: String,
        identity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
    ): TrustDecision

    public suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys?
}
