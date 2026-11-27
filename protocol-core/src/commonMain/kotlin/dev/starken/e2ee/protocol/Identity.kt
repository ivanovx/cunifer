package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Публичната част на идентичността: [signingKey] (Ed25519) е тази, на която се вярва и която се показва в safety number. */
public class IdentityPublicKeys(
    public val signingKey: PublicKeyBytes,
    public val dhKey: PublicKeyBytes,
)

/**
 * Дългосрочна идентичност = два ключа: Ed25519 за подписи и X25519 за DH в X3DH.
 * DH ключът се обвързва с подписващия чрез подписа на signed prekey (виж [PreKeyBundle]).
 * (Алтернатива за по-късно: XEdDSA — един X25519 ключ за двете роли.)
 */
public class IdentityKeyPair(
    public val signing: KeyPairBytes,
    public val dh: KeyPairBytes,
) : AutoCloseable {
    public val publicKeys: IdentityPublicKeys get() = IdentityPublicKeys(signing.publicKey, dh.publicKey)

    override fun close() {
        signing.close()
        dh.close()
    }

    public companion object {
        public fun generate(suite: CryptoSuite): IdentityKeyPair =
            IdentityKeyPair(suite.signer.generateKeyPair(), suite.keyAgreement.generateKeyPair())
    }
}

public enum class TrustDecision {
    /** Не сме виждали идентичност за този peer (TOFU). */
    FIRST_USE,

    /** Съвпада със запазената. */
    TRUSTED,

    /** Различава се от запазената — изисква изрично решение, никога тихо презаписване. */
    UNTRUSTED_CHANGED_KEY,
}

/**
 * Хранилище за идентичности. [evaluateTrust] НЕ променя състояние; запис става само чрез [recordIdentity],
 * след успешен handshake (TOFU) или след изрично потребителско приемане на промяна.
 */
public interface IdentityKeyStore {
    public suspend fun getLocalIdentity(): IdentityKeyPair

    public suspend fun getRegistrationId(): Int

    public suspend fun evaluateTrust(peer: PeerAddress, identitySigningKey: PublicKeyBytes): TrustDecision

    public suspend fun recordIdentity(peer: PeerAddress, identitySigningKey: PublicKeyBytes)

    public suspend fun getRemoteIdentity(peer: PeerAddress): PublicKeyBytes?
}

public class InMemoryIdentityKeyStore(
    private val identity: IdentityKeyPair,
    private val registrationId: Int,
) : IdentityKeyStore {
    private val mutex = Mutex()
    private val remote = HashMap<PeerAddress, PublicKeyBytes>()

    init {
        require(registrationId >= 0) { "registrationId must be non-negative" }
    }

    override suspend fun getLocalIdentity(): IdentityKeyPair = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(peer: PeerAddress, identitySigningKey: PublicKeyBytes): TrustDecision =
        mutex.withLock {
            val known = remote[peer]
            when {
                known == null -> TrustDecision.FIRST_USE
                known == identitySigningKey -> TrustDecision.TRUSTED
                else -> TrustDecision.UNTRUSTED_CHANGED_KEY
            }
        }

    override suspend fun recordIdentity(peer: PeerAddress, identitySigningKey: PublicKeyBytes) {
        mutex.withLock { remote[peer] = identitySigningKey }
    }

    override suspend fun getRemoteIdentity(peer: PeerAddress): PublicKeyBytes? = mutex.withLock { remote[peer] }
}
