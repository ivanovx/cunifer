package dev.starken.e2ee.protocol.domain.handshake

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.OneTimePreKeyRecord
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.SignedPreKeyRecord
import dev.starken.e2ee.protocol.peerAddress

/**
 * V2 handshake композиция: смесва X3DH резултата и еднократния ML-KEM-768 секрет чрез
 * версиониран KDF, обвързан с transcript. Обикновеният ratchet packet остава във формат V1.
 */
internal class PqXdh(
    private val suite: CryptoSuite,
    private val x3dh: X3dh,
) {
    class Initiation(
        val secret: SecretBytes,
        val ephemeral: dev.starken.e2ee.crypto.KeyPairBytes,
        val mlKemCiphertext: ByteArray,
    )

    fun initiate(
        identity: IdentityKeyPair,
        bundle: PreKeyBundle,
        sender: PeerAddress,
        senderRegistrationId: Int,
    ): Initiation {
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        val publicKey = bundle.oneTimeMlKemPreKey ?: throw ProtocolError.HandshakeFailed()
        val preKeyId = bundle.oneTimeMlKemPreKeyId ?: throw ProtocolError.HandshakeFailed()
        val classical = x3dh.initiate(identity, bundle)
        try {
            val encapsulation = mlKem.encapsulate(publicKey)
            try {
                val info = transcript(
                    sender, bundle.address, senderRegistrationId, bundle.registrationId,
                    identity.signing.publicKey, identity.dh.publicKey, bundle.identityDhKey,
                    classical.ephemeral.publicKey, bundle.signedPreKeyId, bundle.signedPreKey,
                    bundle.oneTimePreKeyId, preKeyId, publicKey, encapsulation.ciphertext,
                )
                val secret = mix(classical.secret, encapsulation.sharedSecret, info)
                return Initiation(secret, classical.ephemeral, encapsulation.ciphertext)
            } finally {
                encapsulation.sharedSecret.wipe()
            }
        } catch (t: Throwable) {
            classical.ephemeral.close()
            throw t
        } finally {
            classical.secret.wipe()
        }
    }

    fun respond(
        classicalSecret: SecretBytes,
        ciphertext: ByteArray,
        privateKey: SecretBytes,
        sender: PeerAddress,
        recipient: PeerAddress,
        senderRegistrationId: Int,
        recipientRegistrationId: Int,
        senderSigningKey: PublicKeyBytes,
        senderIdentityDhKey: PublicKeyBytes,
        recipientIdentityDhKey: PublicKeyBytes,
        ephemeralKey: PublicKeyBytes,
        signedPreKeyId: Int,
        signedPreKey: PublicKeyBytes,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int,
        oneTimeMlKemPublicKey: dev.starken.e2ee.crypto.MlKem768PublicKey,
    ): SecretBytes {
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        if (ciphertext.size != MlKem768Encapsulation.CIPHERTEXT_SIZE) throw ProtocolError.HandshakeFailed()
        val kemSecret = mlKem.decapsulate(ciphertext, privateKey)
        try {
            val info = transcript(
                sender, recipient, senderRegistrationId, recipientRegistrationId,
                senderSigningKey, senderIdentityDhKey, recipientIdentityDhKey, ephemeralKey,
                signedPreKeyId, signedPreKey, oneTimePreKeyId, oneTimeMlKemPreKeyId,
                oneTimeMlKemPublicKey, ciphertext,
            )
            return mix(classicalSecret, kemSecret, info)
        } finally {
            kemSecret.wipe()
        }
    }

    private fun mix(classical: SecretBytes, kem: SecretBytes, info: ByteArray): SecretBytes {
        val inputBytes = ByteArray(64)
        try {
            classical.withBytes { it.copyInto(inputBytes, 0) }
            kem.withBytes { it.copyInto(inputBytes, 32) }
            val input = SecretBytes.adopt(inputBytes.copyOf())
            try {
                return suite.kdf.derive(
                    input,
                    DomainContext(ProtocolVersion.V2, DomainPurposes.PQXDH_SECRET, info),
                    MlKem768Encapsulation.SHARED_SECRET_SIZE,
                )
            } finally {
                input.wipe()
            }
        } finally {
            inputBytes.fill(0)
        }
    }

    private fun transcript(
        sender: PeerAddress,
        recipient: PeerAddress,
        senderRegistrationId: Int,
        recipientRegistrationId: Int,
        senderSigningKey: PublicKeyBytes,
        senderIdentityDhKey: PublicKeyBytes,
        recipientIdentityDhKey: PublicKeyBytes,
        ephemeralKey: PublicKeyBytes,
        signedPreKeyId: Int,
        signedPreKey: PublicKeyBytes,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int,
        oneTimeMlKemPublicKey: dev.starken.e2ee.crypto.MlKem768PublicKey,
        ciphertext: ByteArray,
    ): ByteArray {
        val w = BinaryWriter(2048)
        w.u8(suite.suiteId)
        w.peerAddress(sender)
        w.peerAddress(recipient)
        w.u32(senderRegistrationId.toLong())
        w.u32(recipientRegistrationId.toLong())
        w.bytes(senderSigningKey.copyBytes())
        w.bytes(senderIdentityDhKey.copyBytes())
        w.bytes(recipientIdentityDhKey.copyBytes())
        w.bytes(ephemeralKey.copyBytes())
        w.u32(signedPreKeyId.toLong())
        w.bytes(signedPreKey.copyBytes())
        if (oneTimePreKeyId == null) {
            w.u8(0)
        } else {
            w.u8(1)
            w.u32(oneTimePreKeyId.toLong())
        }
        w.u32(oneTimeMlKemPreKeyId.toLong())
        w.bytes(oneTimeMlKemPublicKey.copyBytes())
        w.bytes(ciphertext)
        return w.toByteArray()
    }
}
