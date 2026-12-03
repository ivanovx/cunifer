package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyBundleVerifier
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
        ).encode()
    }
}
