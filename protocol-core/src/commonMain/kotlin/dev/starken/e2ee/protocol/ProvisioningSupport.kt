package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

private const val PAYLOAD_VERSION = 1
private val PROVISION_MAGIC: ByteArray = "starken-e2ee/provision".encodeToByteArray()

internal fun provisioningKeys(
    suite: CryptoSuite,
    shared: SecretBytes,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): MessageKeyMaterial {
    val info = Bytes.concat(linkId, newDeviceKey.copyBytes(), senderKey.copyBytes())
    val out = suite.kdf.derive(
        shared,
        DomainContext(ProtocolVersion.V1, DomainPurposes.PROVISIONING, info),
        AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE,
    )
    try {
        return out.withBytes {
            MessageKeyMaterial(
                SecretBytes.adopt(it.copyOfRange(0, AeadCipher.KEY_SIZE)),
                it.copyOfRange(AeadCipher.KEY_SIZE, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE),
            )
        }
    } finally {
        out.wipe()
    }
}

internal fun provisioningAad(
    version: Int,
    suiteId: Int,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): ByteArray {
    val w = BinaryWriter(128)
    w.bytes(PROVISION_MAGIC)
    w.u8(version)
    w.u8(suiteId)
    w.lengthPrefixed(linkId)
    w.bytes(newDeviceKey.copyBytes())
    w.bytes(senderKey.copyBytes())
    return w.toByteArray()
}

/** payload = version u8 | address | signingPriv[32] | signingPub[32] | dhPriv[32] | dhPub[32] */
internal fun encodePayload(address: PeerAddress, identity: IdentityKeyPair): ByteArray {
    val w = BinaryWriter(256)
    try {
        w.u8(PAYLOAD_VERSION)
        w.peerAddress(address)
        identity.signing.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.signing.publicKey.copyBytes())
        identity.dh.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.dh.publicKey.copyBytes())
        return w.toByteArray()
    } finally {
        w.wipe()
    }
}

internal fun decodePayload(bytes: ByteArray): Pair<PeerAddress, IdentityKeyPair> {
    var signingPrivate: ByteArray? = null
    var dhPrivate: ByteArray? = null
    try {
        val r = BinaryReader(bytes)
        if (r.u8() != PAYLOAD_VERSION) throw ProtocolError.MalformedPacket()
        val address = r.peerAddress()
        val sp = r.bytes(PublicKeyBytes.SIZE).also { signingPrivate = it }
        val spub = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        val dp = r.bytes(PublicKeyBytes.SIZE).also { dhPrivate = it }
        val dpub = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        r.requireFullyConsumed()
        val identity = IdentityKeyPair(
            KeyPairBytes(SecretBytes.adopt(sp), spub),
            KeyPairBytes(SecretBytes.adopt(dp), dpub),
        )
        signingPrivate = null
        dhPrivate = null
        return Pair(address, identity)
    } finally {
        signingPrivate?.fill(0)
        dhPrivate?.fill(0)
    }
}

/**
 * Провайдър-агностична проверка, че публичните и частните ключове си съответстват.
 */
internal fun IdentityKeyPair.verifyConsistency(suite: CryptoSuite) {
    val probe = suite.keyAgreement.generateKeyPair()
    try {
        val a = suite.keyAgreement.agree(dh.privateKey, probe.publicKey)
        val b = suite.keyAgreement.agree(probe.privateKey, dh.publicKey)
        val dhOk = try {
            ConstantTime.contentEquals(a.copyBytes(), b.copyBytes())
        } finally {
            a.wipe()
            b.wipe()
        }
        if (!dhOk) throw ProtocolError.ProvisioningFailed()

        val domain = DomainContext(ProtocolVersion.V1, DomainPurposes.IDENTITY_CHECK, byteArrayOf(suite.suiteId.toByte()))
        val challenge = suite.random.nextBytes(32)
        val signature = suite.signer.sign(signing.privateKey, challenge, domain)
        if (!suite.verifier.verify(signing.publicKey, challenge, signature, domain)) throw ProtocolError.ProvisioningFailed()
    } catch (e: CryptoException) {
        throw ProtocolError.ProvisioningFailed(e)
    } finally {
        probe.close()
    }
}
