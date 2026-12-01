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
 * Проверка на bundle БЕЗ състояние и без trust: структура, версия, suite, адрес, възраст, валидност на DH ключовете и
 * домейн-свързан подпис. Ползва се от клиента ([PreKeyBundleValidator]) и от сървъра (който няма trust стор и само
 * отхвърля невалидни качвания). Подписът доказва само вътрешна консистентност; самоличността идва от trust решение
 * на клиента (или от закачен идентичен ключ на сървъра).
 */
public class PreKeyBundleVerifier(
    private val suite: CryptoSuite,
    private val policy: BundlePolicy = BundlePolicy(),
) {
    public fun verify(expectedPeer: PeerAddress, bundle: PreKeyBundle, nowMillis: Long) {
        if (bundle.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(bundle.version)
        if (bundle.suiteId != suite.suiteId) throw ProtocolError.HandshakeFailed()
        if (bundle.address != expectedPeer) throw ProtocolError.HandshakeFailed()

        val age = nowMillis - bundle.signedPreKeyTimestampMillis
        if (age < -policy.maxClockSkewMillis) throw ProtocolError.HandshakeFailed()
        if (age > policy.maxSignedPreKeyAgeMillis) throw ProtocolError.KeyExpiredOrRotated()

        verifyDhPublicKey(bundle.identityDhKey)
        verifyDhPublicKey(bundle.signedPreKey)
        bundle.oneTimePreKey?.let { verifyDhPublicKey(it) }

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
    }

    /** Провайдър-агностична проверка: DH с еднократен ключ; нискоредов/нулев резултат => InvalidPublicKey. */
    public fun verifyDhPublicKey(key: PublicKeyBytes) {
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

/**
 * Валидация на получен bundle от клиента (spec §6.2): [PreKeyBundleVerifier] + trust решение (по ПОТРЕБИТЕЛ: всички
 * устройства на един потребител споделят идентичност). Нищо не се записва и никой one-time prekey не се консумира —
 * запис на идентичността ([IdentityKeyStore.recordIdentity]) прави извикващият след успешен handshake.
 *
 * Подписът се проверява преди trust, за да не се питат стореве за непотвърдени данни.
 */
public class PreKeyBundleValidator(
    suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val policy: BundlePolicy = BundlePolicy(),
) {
    private val verifier = PreKeyBundleVerifier(suite, policy)

    public suspend fun validate(expectedPeer: PeerAddress, bundle: PreKeyBundle, nowMillis: Long): ValidatedPreKeyBundle {
        verifier.verify(expectedPeer, bundle, nowMillis)

        val trust = identities.evaluateTrust(expectedPeer.userId, IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey))
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && policy.identityChangePolicy == IdentityChangePolicy.REJECT) {
            throw ProtocolError.UntrustedIdentity()
        }
        return ValidatedPreKeyBundle(bundle, trust)
    }
}
