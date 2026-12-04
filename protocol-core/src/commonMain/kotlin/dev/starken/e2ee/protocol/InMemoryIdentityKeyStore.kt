package dev.starken.e2ee.protocol

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class InMemoryIdentityKeyStore(
    private val localAddress: PeerAddress,
    private val identity: IdentityKeyPair,
    private val registrationId: Int,
) : IdentityKeyStore {
    private val mutex = Mutex()
    private val remote = HashMap<String, IdentityPublicKeys>()

    init {
        require(registrationId >= 0) { "registrationId must be non-negative" }
    }

    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): IdentityKeyPair = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, identity: IdentityPublicKeys): TrustDecision =
        mutex.withLock {
            val known = knownIdentity(userId)
            when {
                known == null -> TrustDecision.FIRST_USE
                known == identity -> TrustDecision.TRUSTED
                else -> TrustDecision.UNTRUSTED_CHANGED_KEY
            }
        }

    override suspend fun recordIdentity(userId: String, identity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        mutex.withLock { remote[userId] = identity }
    }

    override suspend fun recordIdentityIfAccepted(
        userId: String,
        identity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
    ): TrustDecision {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        return mutex.withLock {
            val known = remote[userId]
            val decision = when {
                known == null -> TrustDecision.FIRST_USE
                known == identity -> TrustDecision.TRUSTED
                else -> TrustDecision.UNTRUSTED_CHANGED_KEY
            }
            if (decision == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (decision != TrustDecision.TRUSTED) remote[userId] = identity
            decision
        }
    }

    override suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys? =
        mutex.withLock { knownIdentity(userId) }

    private fun knownIdentity(userId: String): IdentityPublicKeys? =
        if (userId == localAddress.userId) identity.publicKeys else remote[userId]
}
