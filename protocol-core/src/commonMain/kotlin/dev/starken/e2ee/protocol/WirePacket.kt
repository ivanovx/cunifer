package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

/** MESSAGE е [WirePacket]; PREKEY_MESSAGE (първо съобщение с X3DH данни) има собствен формат — виж [PreKeyMessage]. */
public enum class PacketType(public val code: Int) {
    MESSAGE(1),
    PREKEY_MESSAGE(2),
    ;

    public companion object {
        public fun fromCode(code: Int): PacketType? = entries.firstOrNull { it.code == code }
    }
}

/**
 * Каноничен формат (version 1), всичко big-endian:
 *
 * ```
 * offset size field
 * 0      1    version            (= 1)
 * 1      1    suiteId            (1..255)
 * 2      1    packetType         (1 = MESSAGE)
 * 3      32   ratchetKey         (DHs public, X25519)
 * 35     4    previousCounter    (PN, u32)
 * 39     4    counter            (N, u32)
 * 43     4    ciphertextLength   (u32, >= 16)
 * 47     n    ciphertext || tag
 * ```
 *
 * Първите 43 байта са "header" и влизат в AAD. Nonce НЕ се предава — извлича се от message key.
 */
public class WirePacket(
    public val version: Int,
    public val suiteId: Int,
    public val packetType: PacketType,
    public val ratchetKey: PublicKeyBytes,
    public val previousCounter: Long,
    public val counter: Long,
    ciphertext: ByteArray,
) {
    private val ciphertextBytes: ByteArray = ciphertext.copyOf()

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(packetType == PacketType.MESSAGE) { "WirePacket carries MESSAGE only" }
        require(previousCounter in 0..MAX_COUNTER) { "previousCounter out of range" }
        require(counter in 0..MAX_COUNTER) { "counter out of range" }
        require(ciphertextBytes.size >= AeadCipher.TAG_SIZE) { "ciphertext shorter than the AEAD tag" }
    }

    public val ciphertext: ByteArray get() = ciphertextBytes.copyOf()

    /** Канонични header байтове — точно това се подава в AAD. */
    public fun headerBytes(): ByteArray = encodeHeader(version, suiteId, packetType, ratchetKey, previousCounter, counter)

    public fun encode(): ByteArray {
        val w = BinaryWriter(HEADER_SIZE + 4 + ciphertextBytes.size)
        w.bytes(headerBytes())
        w.lengthPrefixed(ciphertextBytes)
        return w.toByteArray()
    }

    override fun equals(other: Any?): Boolean =
        other is WirePacket &&
            version == other.version &&
            suiteId == other.suiteId &&
            packetType == other.packetType &&
            ratchetKey == other.ratchetKey &&
            previousCounter == other.previousCounter &&
            counter == other.counter &&
            ciphertextBytes.contentEquals(other.ciphertextBytes)

    override fun hashCode(): Int {
        var h = version
        h = 31 * h + suiteId
        h = 31 * h + packetType.hashCode()
        h = 31 * h + ratchetKey.hashCode()
        h = 31 * h + previousCounter.hashCode()
        h = 31 * h + counter.hashCode()
        return 31 * h + ciphertextBytes.contentHashCode()
    }

    override fun toString(): String = "WirePacket(v=$version, suite=$suiteId, type=$packetType, pn=$previousCounter, n=$counter)"

    public companion object {
        public const val HEADER_SIZE: Int = 3 + PublicKeyBytes.SIZE + 4 + 4
        public const val MAX_COUNTER: Long = 0xFFFF_FFFFL

        /** Позволява header (и оттам AAD) да се изчисли ПРЕДИ да съществува ciphertext. */
        public fun encodeHeader(
            version: Int,
            suiteId: Int,
            packetType: PacketType,
            ratchetKey: PublicKeyBytes,
            previousCounter: Long,
            counter: Long,
        ): ByteArray {
            val w = BinaryWriter(HEADER_SIZE)
            w.u8(version)
            w.u8(suiteId)
            w.u8(packetType.code)
            w.bytes(ratchetKey.copyBytes())
            w.u32(previousCounter)
            w.u32(counter)
            return w.toByteArray()
        }

        /**
         * Строго парсване на недоверени байтове. Размерът се проверява преди всичко останало;
         * непозната версия се докладва отделно ([ProtocolError.UnsupportedVersion]); всичко друго е
         * [ProtocolError.MalformedPacket]. suiteId се сверява с конфигурирания suite от извикващия.
         */
        public fun decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): WirePacket {
            if (bytes.size > limits.maxPacketBytes) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            val type = PacketType.fromCode(r.u8()) ?: throw ProtocolError.MalformedPacket()
            if (type != PacketType.MESSAGE) throw ProtocolError.MalformedPacket()
            val ratchetKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val previousCounter = r.u32()
            val counter = r.u32()
            val ciphertext = r.lengthPrefixed(limits.maxPacketBytes)
            r.requireFullyConsumed()
            if (ciphertext.size < AeadCipher.TAG_SIZE) throw ProtocolError.MalformedPacket()
            return WirePacket(version, suiteId, type, ratchetKey, previousCounter, counter, ciphertext)
        }
    }
}
