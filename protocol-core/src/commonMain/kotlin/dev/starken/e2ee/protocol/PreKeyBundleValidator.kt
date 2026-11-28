package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

public enum class IdentityChangePolicy {
    /** Сменен идентичен ключ => [ProtocolError.UntrustedIdentity]. */
    REJECT,

    /** Връща [TrustDecision.UNTRUSTED_CHANGED_KEY]; извикващият показва предупреждение и решава. */
    ALLOW_WITH_FLAG,
}

public class BundlePolicy(
    public val maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
    public val maxClockSkewMillis: Long = 5L * 60 * 1000,
    public val identityChangePolicy: IdentityChangePolicy = IdentityChangePolicy.REJECT,
) {
    init {
        require(maxSignedPreKeyAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }
}

public class ValidatedPreKeyBundle(
    public val bundle: PreKeyBundle,
    public val trust: TrustDecision,
)

/**
 * Валидация на получен bundle (spec §6.2). Нищо не се записва и никой one-time prekey не се консумира —
 * запис на идентичността ([IdentityKeyStore.recordIdentity]) прави извикващият след успешен handshake.
 *
 * Ред: структура/версия/suite/адрес/възраст -> валидност на DH ключовете -> домейн-свързан подпис ->
 * trust решение (по ПОТРЕБИТЕЛ: всички устройства на един потребител споделят идентичност). Подписът се проверява преди trust, за да не се питат стореве за непотвърдени данни;
 * сам по себе си подписът доказва само вътрешна консистентност — самоличността идва от trust решението.
 */
public class PreKeyBundleValidator(
    private val suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val policy: BundlePolicy = BundlePolicy(),
) {
    public suspend fun validate(expectedPeer: PeerAddress, bundle: PreKeyBundle, nowMillis: Long): ValidatedPreKeyBundle {
        if (bundle.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(bundle.version)
        if (bundle.suiteId != suite.suiteId) throw ProtocolError.HandshakeFailed()
        if (bundle.address != expectedPeer) throw ProtocolError.HandshakeFailed()

        val age = nowMillis - bundle.signedPreKeyTimestampMillis
        if (age < -policy.maxClockSkewMillis) throw ProtocolError.HandshakeFailed()
        if (age > policy.maxSignedPreKeyAgeMillis) throw ProtocolError.KeyExpiredOrRotated()

        requireUsableDhKey(bundle.identityDhKey)
        requireUsableDhKey(bundle.signedPreKey)
        bundle.oneTimePreKey?.let { requireUsableDhKey(it) }

        val valid = try {
            suite.verifier.verify(
                bundle.identitySigningKey,
                bundle.signedPayload(),
                bundle.signedPreKeySignature,
                PreKeyBundle.signingDomain(bundle.version, bundle.suiteId),
            )
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        if (!valid) throw ProtocolError.InvalidSignature()

        val trust = identities.evaluateTrust(expectedPeer.userId, IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey))
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && policy.identityChangePolicy == IdentityChangePolicy.REJECT) {
            throw ProtocolError.UntrustedIdentity()
        }
        return ValidatedPreKeyBundle(bundle, trust)
    }

    /** Провайдър-агностична проверка: DH с еднократен ключ; нискоредов/нулев резултат => InvalidPublicKey. */
    private fun requireUsableDhKey(key: PublicKeyBytes) {
        val probe = suite.keyAgreement.generateKeyPair()
        try {
            suite.keyAgreement.agree(probe.privateKey, key).wipe()
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        } finally {
            probe.close()
        }
    }
}
