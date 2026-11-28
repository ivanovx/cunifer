package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Публичната идентичност на ПОТРЕБИТЕЛЯ (обща за всичките му устройства): [signingKey] (Ed25519) подписва
 * prekeys, [dhKey] (X25519) участва в X3DH и в safety number-а (виж [SafetyNumberGenerator]).
 */
public class IdentityPublicKeys(
    public val signingKey: PublicKeyBytes,
    public val dhKey: PublicKeyBytes,
) {
    override fun equals(other: Any?): Boolean =
        other is IdentityPublicKeys && signingKey == other.signingKey && dhKey == other.dhKey

    override fun hashCode(): Int = 31 * signingKey.hashCode() + dhKey.hashCode()

    override fun toString(): String = "IdentityPublicKeys(signing=$signingKey, dh=$dhKey)"
}

/**
 * Дългосрочна идентичност на потребителя = два ключа (Ed25519 за подписи + X25519 за DH).
 *
 * Модел на Signal: ЕДИН [IdentityKeyPair] на потребител, споделен от всички негови устройства
 * (прехвърля се при свързване на ново устройство — provisioning, извън обхвата на тази версия).
 * Устройствата се различават по [PeerAddress.deviceId], registrationId и собствени prekeys.
 * Компромис: компрометирано устройство разкрива идентичния ключ на акаунта.
 * (Алтернатива за по-късно: ключ на устройство, заверен от акаунтен ключ.)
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
    /** Не сме виждали идентичност за този потребител (TOFU). */
    FIRST_USE,

    /** Съвпада със запазената (и двата ключа). */
    TRUSTED,

    /** Различава се от запазената — изисква изрично решение, никога тихо презаписване. */
    UNTRUSTED_CHANGED_KEY,
}

/**
 * Хранилище за идентичности. Доверието е по ПОТРЕБИТЕЛ ([userId]), не по устройство: след като идентичността
 * на потребителя е приета, всяко негово ново устройство с ТОЗИ идентичен ключ е доверено без нов TOFU, а
 * устройство с различен ключ е [TrustDecision.UNTRUSTED_CHANGED_KEY]. Собственият акаунт се сравнява с
 * локалната идентичност (така неговите други устройства се доверяват автоматично, а чужд ключ — не).
 *
 * [evaluateTrust] НЕ променя състояние; запис става само чрез [recordIdentity], след успешен handshake (TOFU)
 * или след изрично потребителско приемане на промяна.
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

    public suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys?
}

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

    override suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys? = mutex.withLock { knownIdentity(userId) }

    private fun knownIdentity(userId: String): IdentityPublicKeys? =
        if (userId == localAddress.userId) this.identity.publicKeys else remote[userId]
}
