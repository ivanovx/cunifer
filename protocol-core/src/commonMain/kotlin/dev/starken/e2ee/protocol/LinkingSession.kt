package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.ProtocolVersion

/** Еднократна сесия на свързване; ефемерният таен ключ се зануллява след успех или [close]. */
public class LinkingSession internal constructor(
    private val suite: CryptoSuite,
    private val ephemeral: KeyPairBytes,
    public val request: LinkingRequest,
) : AutoCloseable {
    private var finished = false

    /**
     * Дешифрира и валидира получената идентичност. При грешка сесията остава отворена (може да дойде верен
     * плик); при успех е завършена и повторно извикване дава [IllegalStateException].
     */
    public fun accept(envelope: ProvisioningEnvelope): ProvisionedIdentity {
        check(!finished) { "linking session already finished" }
        if (envelope.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(envelope.version)
        if (envelope.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()

        val shared = try {
            suite.keyAgreement.agree(ephemeral.privateKey, envelope.senderEphemeralKey)
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.ProvisioningFailed(e)
        }
        val material = try {
            provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey)
        } finally {
            shared.wipe()
        }
        val aad = provisioningAad(
            envelope.version, envelope.suiteId, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey,
        )
        val plaintext = try {
            suite.aead.decrypt(material.aeadKey, material.nonce, envelope.ciphertext, aad)
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.ProvisioningFailed(e)
        } finally {
            material.close()
        }
        val decoded = try {
            decodePayload(plaintext)
        } finally {
            plaintext.fill(0)
        }
        try {
            decoded.second.verifyConsistency(suite)
        } catch (e: Throwable) {
            decoded.second.close()
            throw e
        }
        finished = true
        ephemeral.close()
        return ProvisionedIdentity(decoded.first, decoded.second)
    }

    override fun close() {
        finished = true
        ephemeral.close()
    }
}
