package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

/**
 * Симетричната част на едно съобщение: message seed -> (ключ, nonce) -> AEAD със каноничен AAD -> [WirePacket].
 * Не пази състояние; ratchet напредването и commit-ът са отговорност на извикващия (ProtocolEngine).
 */
public class MessageCipher(
    private val suite: CryptoSuite,
    private val kdf: RatchetKdf,
) {
    /** Консумира [message]: seed-ът се зануллява, защото е еднократен. */
    public fun seal(
        message: ChainMessage,
        ratchetKey: PublicKeyBytes,
        previousCounter: Long,
        plaintext: ByteArray,
        context: PairwiseContext,
        appContext: ByteArray = ByteArray(0),
    ): WirePacket {
        require(message.number in 0..WirePacket.MAX_COUNTER) { "message number out of range" }
        val material = kdf.expandMessageKey(message.seed)
        try {
            val header = WirePacket.encodeHeader(
                ProtocolVersion.V1, suite.suiteId, PacketType.MESSAGE, ratchetKey, previousCounter, message.number,
            )
            val aad = AadBuilder.pairwise(ProtocolVersion.V1, suite.suiteId, header, context, appContext)
            val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad)
            return WirePacket(
                ProtocolVersion.V1, suite.suiteId, PacketType.MESSAGE, ratchetKey, previousCounter, message.number, ciphertext,
            )
        } finally {
            material.close()
            message.seed.wipe()
        }
    }

    /**
     * Автентикира и дешифрира. [messageSeed] НЕ се зануллява (собственик е извикващият: той прави commit
     * само при успех). При грешка не се връща plaintext и нищо не е променено.
     */
    public fun open(
        messageSeed: SecretBytes,
        packet: WirePacket,
        context: PairwiseContext,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray {
        if (packet.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        val aad = AadBuilder.pairwise(packet, context, appContext)
        val material = kdf.expandMessageKey(messageSeed)
        try {
            return suite.aead.decrypt(material.aeadKey, material.nonce, packet.ciphertext, aad)
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.AeadAuthenticationFailed(e)
        } finally {
            material.close()
        }
    }
}
