package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

/** Отговорът на основното устройство: ефемерен ключ + шифрован идентичен ключ. */
public class ProvisioningEnvelope(
    public val version: Int,
    public val suiteId: Int,
    public val senderEphemeralKey: PublicKeyBytes,
    ciphertext: ByteArray,
) {
    private val ciphertextBytes: ByteArray = ciphertext.copyOf()

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(ciphertextBytes.size >= AeadCipher.TAG_SIZE) { "ciphertext shorter than the AEAD tag" }
    }

    public val ciphertext: ByteArray get() = ciphertextBytes.copyOf()

    /** version u8 | suiteId u8 | senderEphemeralKey[32] | lp(ciphertext) */
    public fun encode(): ByteArray {
        val w = BinaryWriter(2 + PublicKeyBytes.SIZE + 4 + ciphertextBytes.size)
        w.u8(version)
        w.u8(suiteId)
        w.bytes(senderEphemeralKey.copyBytes())
        w.lengthPrefixed(ciphertextBytes)
        return w.toByteArray()
    }

    public companion object {
        public const val MAX_ENCODED_BYTES: Int = 2048

        public fun decode(bytes: ByteArray): ProvisioningEnvelope {
            if (bytes.size > MAX_ENCODED_BYTES) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            val key = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val ciphertext = r.lengthPrefixed(MAX_ENCODED_BYTES)
            r.requireFullyConsumed()
            if (ciphertext.size < AeadCipher.TAG_SIZE) throw ProtocolError.MalformedPacket()
            return ProvisioningEnvelope(version, suiteId, key, ciphertext)
        }
    }
}
