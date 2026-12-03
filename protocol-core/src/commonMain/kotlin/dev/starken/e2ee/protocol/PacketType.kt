package dev.starken.e2ee.protocol

/** MESSAGE е [WirePacket]; PREKEY_MESSAGE носи X3DH данни. */
public enum class PacketType(public val code: Int) {
    MESSAGE(1),
    PREKEY_MESSAGE(2),
    ;

    public companion object {
        public fun fromCode(code: Int): PacketType? = entries.firstOrNull { it.code == code }
    }
}
