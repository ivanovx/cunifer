package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

/**
 * Първото съобщение на инициатора (packetType = 2): носи X3DH данните плюс обикновено съобщение ([inner]).
 * Инициаторът го праща за ВСЯКО съобщение, докато не получи отговор (първото може да се изгуби).
 *
 * Подписът от Ed25519 идентичния ключ доказва притежание на подписващия ключ и вързва подателя, получателя
 * (адрес на устройството), registrationId, идентичните ключове, ефемерния ключ и използваните prekey ids.
 *
 * Wire layout (v1/v2, big-endian; v2 carries a one-time ML-KEM ciphertext):
 * ```
 * version u8 | suiteId u8 | packetType u8 (= 2) | sender address | registrationId u32
 * identitySigningKey[32] | identityDhKey[32] | ephemeralKey[32]
 * signedPreKeyId u32 | hasOneTimePreKey u8 (0|1) [ | oneTimePreKeyId u32 ]
 * [ V2: oneTimeMlKemPreKeyId u32 | mlKemCiphertext[1088] ]
 * signature[64] | lp(inner WirePacket)
 * ```
 */
public class PreKeyMessage(
    public val version: Int,
    public val suiteId: Int,
    public val sender: PeerAddress,
    public val registrationId: Int,
    public val identitySigningKey: PublicKeyBytes,
    public val identityDhKey: PublicKeyBytes,
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val inner: WirePacket,
    public val oneTimeMlKemPreKeyId: Int? = null,
    oneTimeMlKemCiphertext: ByteArray? = null,
) {
    private val signatureBytes: ByteArray = signature.copyOf()
    private val mlKemCiphertextBytes: ByteArray? = oneTimeMlKemCiphertext?.copyOf()

    init {
        require(version in ProtocolVersion.V1..ProtocolVersion.V2) { "unsupported prekey message version" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(registrationId >= 0 && signedPreKeyId >= 0) { "ids must be non-negative" }
        require(oneTimePreKeyId == null || oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        require(signatureBytes.size == SIGNATURE_SIZE) { "signature must be $SIGNATURE_SIZE bytes" }
        require(inner.version == ProtocolVersion.V1 && inner.suiteId == suiteId) {
            "inner ratchet packet must use version 1 and match the suite"
        }
        require((version == ProtocolVersion.V2) == (oneTimeMlKemPreKeyId != null)) {
            "version 2 prekey messages require a one-time ML-KEM prekey"
        }
        require((oneTimeMlKemPreKeyId == null) == (mlKemCiphertextBytes == null)) {
            "one-time ML-KEM prekey id and ciphertext go together"
        }
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) {
            "oneTimeMlKemPreKeyId must be non-negative"
        }
        require(
            mlKemCiphertextBytes == null ||
                mlKemCiphertextBytes.size == MlKem768Encapsulation.CIPHERTEXT_SIZE,
        ) { "invalid ML-KEM-768 ciphertext size" }
    }

    public val signature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemCiphertext: ByteArray? get() = mlKemCiphertextBytes?.copyOf()

    public fun encode(): ByteArray {
        val w = BinaryWriter(256 + inner.ciphertext.size)
        w.u8(version)
        w.u8(suiteId)
        w.u8(PacketType.PREKEY_MESSAGE.code)
        w.peerAddress(sender)
        w.u32(registrationId.toLong())
        w.bytes(identitySigningKey.copyBytes())
        w.bytes(identityDhKey.copyBytes())
        w.bytes(ephemeralKey.copyBytes())
        w.u32(signedPreKeyId.toLong())
        if (oneTimePreKeyId != null) {
            w.u8(1)
            w.u32(oneTimePreKeyId.toLong())
        } else {
            w.u8(0)
        }
        if (version == ProtocolVersion.V2) {
            w.u32(checkNotNull(oneTimeMlKemPreKeyId).toLong())
            w.bytes(checkNotNull(mlKemCiphertextBytes))
        }
        w.bytes(signatureBytes)
        w.lengthPrefixed(inner.encode())
        return w.toByteArray()
    }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64

        public fun signingDomain(version: Int, suiteId: Int): DomainContext =
            DomainContext(version, DomainPurposes.PREKEY_MESSAGE, byteArrayOf(suiteId.toByte()))

        /** Каноничното съобщение, което инициаторът подписва. [recipient] е адресът на устройството на Боб. */
        public fun signedPayload(
            sender: PeerAddress,
            recipient: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            ephemeralKey: PublicKeyBytes,
            signedPreKeyId: Int,
            oneTimePreKeyId: Int?,
            oneTimeMlKemPreKeyId: Int? = null,
            oneTimeMlKemCiphertext: ByteArray? = null,
        ): ByteArray {
            require((oneTimeMlKemPreKeyId == null) == (oneTimeMlKemCiphertext == null)) {
                "one-time ML-KEM prekey id and ciphertext go together"
            }
            val w = BinaryWriter(256)
            w.peerAddress(sender)
            w.peerAddress(recipient)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.bytes(ephemeralKey.copyBytes())
            w.u32(signedPreKeyId.toLong())
            if (oneTimePreKeyId != null) {
                w.u8(1)
                w.u32(oneTimePreKeyId.toLong())
            } else {
                w.u8(0)
            }
            if (oneTimeMlKemPreKeyId != null && oneTimeMlKemCiphertext != null) {
                w.u32(oneTimeMlKemPreKeyId.toLong())
                w.bytes(oneTimeMlKemCiphertext)
            }
            return w.toByteArray()
        }

        public fun decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): PreKeyMessage {
            if (bytes.size > limits.maxPacketBytes) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version !in ProtocolVersion.V1..ProtocolVersion.V2) {
                throw ProtocolError.UnsupportedVersion(version)
            }
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            if (r.u8() != PacketType.PREKEY_MESSAGE.code) throw ProtocolError.MalformedPacket()
            val sender = r.peerAddress()
            val registrationId = r.nonNegativeInt()
            val signingKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val dhKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val ephemeral = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val signedPreKeyId = r.nonNegativeInt()
            val oneTimeId: Int? = when (r.u8()) {
                0 -> null
                1 -> r.nonNegativeInt()
                else -> throw ProtocolError.MalformedPacket()
            }
            val oneTimeMlKemId: Int?
            val oneTimeMlKemCiphertext: ByteArray?
            if (version == ProtocolVersion.V2) {
                oneTimeMlKemId = r.nonNegativeInt()
                oneTimeMlKemCiphertext = r.bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE)
            } else {
                oneTimeMlKemId = null
                oneTimeMlKemCiphertext = null
            }
            val signature = r.bytes(SIGNATURE_SIZE)
            val inner = WirePacket.decode(r.lengthPrefixed(limits.maxPacketBytes), limits)
            r.requireFullyConsumed()
            if (inner.version != ProtocolVersion.V1 || inner.suiteId != suiteId) throw ProtocolError.MalformedPacket()
            return PreKeyMessage(
                version, suiteId, sender, registrationId, signingKey, dhKey, ephemeral,
                signedPreKeyId, oneTimeId, signature, inner, oneTimeMlKemId, oneTimeMlKemCiphertext,
            )
        }

        private fun BinaryReader.nonNegativeInt(): Int {
            val v = u32()
            if (v > Int.MAX_VALUE) throw ProtocolError.MalformedPacket()
            return v.toInt()
        }
    }
}
