package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion

/** Страна на ОСНОВНОТО устройство. */
public class DeviceLinkAuthorizer(
    private val suite: CryptoSuite,
    private val maxRequestAgeMillis: Long = 5L * 60 * 1000,
    private val maxClockSkewMillis: Long = 60L * 1000,
) {
    init {
        require(maxRequestAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }

    /**
     * Шифрова [identity] за устройството, изпратило [request], и му определя адрес
     * (`primary.userId`, [assignedDeviceId]). Идентификаторът на устройството обикновено идва от сървъра.
     */
    public fun authorize(
        request: LinkingRequest,
        identity: IdentityKeyPair,
        primary: PeerAddress,
        assignedDeviceId: Int,
        nowMillis: Long,
    ): ProvisioningEnvelope {
        require(assignedDeviceId >= 0 && assignedDeviceId != primary.deviceId) { "invalid assignedDeviceId" }
        if (request.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(request.version)
        if (request.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()
        val age = nowMillis - request.createdAtMillis
        if (age < -maxClockSkewMillis || age > maxRequestAgeMillis) throw ProtocolError.ProvisioningFailed()

        val senderEphemeral = suite.keyAgreement.generateKeyPair()
        try {
            val shared = try {
                suite.keyAgreement.agree(senderEphemeral.privateKey, request.ephemeralKey)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.ProvisioningFailed(e)
            }
            val material = try {
                provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, senderEphemeral.publicKey)
            } finally {
                shared.wipe()
            }
            val plaintext = encodePayload(PeerAddress(primary.userId, assignedDeviceId), identity)
            try {
                val aad = provisioningAad(
                    ProtocolVersion.V1, suite.suiteId, request.linkId, request.ephemeralKey, senderEphemeral.publicKey,
                )
                val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad)
                return ProvisioningEnvelope(ProtocolVersion.V1, suite.suiteId, senderEphemeral.publicKey, ciphertext)
            } finally {
                plaintext.fill(0)
                material.close()
            }
        } finally {
            senderEphemeral.close()
        }
    }
}
