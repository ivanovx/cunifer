package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

/**
 * Проверка bundle без trust state: структура, версия, suite, адрес, възраст, DH ключове и подпис.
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

    /** Провайдър-агностична проверка: DH с еднократен ключ; нискоредов резултат => InvalidPublicKey. */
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
