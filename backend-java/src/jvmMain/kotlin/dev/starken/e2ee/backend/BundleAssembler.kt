package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyBundleVerifier
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyUpload
import dev.starken.e2ee.protocol.ProtocolError

/** Сглобява bundle за изтегляне, като добавя неподлежащо на подписване one-time prekey. */
public object BundleAssembler {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun withOneTimePreKey(bundleBytes: ByteArray, oneTimePreKeyId: Int, oneTimePreKey: ByteArray): ByteArray {
        require(oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        val bundle = PreKeyBundle.decode(bundleBytes)
        require(bundle.oneTimePreKey == null) { "bundle already carries a one-time prekey" }
        if (oneTimePreKey.size != PublicKeyBytes.SIZE) throw ProtocolError.MalformedPacket()
        val key = PublicKeyBytes(oneTimePreKey)
        PreKeyBundleVerifier(Suites.forId(bundle.suiteId)).verifyDhPublicKey(key)
        return PreKeyBundle(
            version = bundle.version,
            suiteId = bundle.suiteId,
            address = bundle.address,
            registrationId = bundle.registrationId,
            identitySigningKey = bundle.identitySigningKey,
            identityDhKey = bundle.identityDhKey,
            signedPreKeyId = bundle.signedPreKeyId,
            signedPreKey = bundle.signedPreKey,
            signedPreKeyTimestampMillis = bundle.signedPreKeyTimestampMillis,
            signedPreKeySignature = bundle.signedPreKeySignature,
            oneTimePreKeyId = oneTimePreKeyId,
            oneTimePreKey = key,
            oneTimeMlKemPreKeyId = bundle.oneTimeMlKemPreKeyId,
            oneTimeMlKemPreKey = bundle.oneTimeMlKemPreKey,
            oneTimeMlKemPreKeySignature = bundle.oneTimeMlKemPreKeySignature,
        ).encode()
    }

    @JvmStatic
    @Throws(ProtocolError::class)
    public fun withOneTimeMlKemPreKey(
        bundleBytes: ByteArray,
        preKey: OneTimeMlKemPreKeyUpload,
    ): ByteArray {
        val bundle = PreKeyBundle.decode(bundleBytes)
        require(bundle.version == ProtocolVersion.V1) {
            "a one-time ML-KEM prekey can only be added to a version 1 bundle"
        }
        val suite = Suites.forId(bundle.suiteId)
        if (suite.mlKem768 == null) throw ProtocolError.PostQuantumUnavailable()
        val valid = try {
            suite.verifier.verify(
                bundle.identitySigningKey,
                PreKeyBundle.oneTimeMlKemSignedPayload(
                    bundle.address, bundle.registrationId, bundle.identitySigningKey, bundle.identityDhKey,
                    preKey.id, preKey.publicKey,
                ),
                preKey.signature,
                PreKeyBundle.oneTimeMlKemSigningDomain(bundle.suiteId),
            )
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        if (!valid) throw ProtocolError.InvalidSignature()
        return PreKeyBundle(
            version = ProtocolVersion.V2,
            suiteId = bundle.suiteId,
            address = bundle.address,
            registrationId = bundle.registrationId,
            identitySigningKey = bundle.identitySigningKey,
            identityDhKey = bundle.identityDhKey,
            signedPreKeyId = bundle.signedPreKeyId,
            signedPreKey = bundle.signedPreKey,
            signedPreKeyTimestampMillis = bundle.signedPreKeyTimestampMillis,
            signedPreKeySignature = bundle.signedPreKeySignature,
            oneTimePreKeyId = bundle.oneTimePreKeyId,
            oneTimePreKey = bundle.oneTimePreKey,
            oneTimeMlKemPreKeyId = preKey.id,
            oneTimeMlKemPreKey = preKey.publicKey,
            oneTimeMlKemPreKeySignature = preKey.signature,
        ).encode()
    }
}
