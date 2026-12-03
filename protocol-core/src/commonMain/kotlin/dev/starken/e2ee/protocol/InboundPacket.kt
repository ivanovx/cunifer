package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.ProtocolVersion

/** Диспечер по типа на пакета (байт 2): обикновено съобщение или съобщение с X3DH данни. */
public sealed class InboundPacket {
    public class Message(public val packet: WirePacket) : InboundPacket()

    public class PreKey(public val message: PreKeyMessage) : InboundPacket()

    public companion object {
        public fun decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): InboundPacket {
            if (bytes.size > limits.maxPacketBytes || bytes.size < 3) throw ProtocolError.MalformedPacket()
            val version = bytes[0].toInt() and 0xFF
            if (version !in ProtocolVersion.V1..ProtocolVersion.V2) throw ProtocolError.UnsupportedVersion(version)
            return when (bytes[2].toInt() and 0xFF) {
                PacketType.MESSAGE.code -> {
                    if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
                    Message(WirePacket.decode(bytes, limits))
                }
                PacketType.PREKEY_MESSAGE.code -> PreKey(PreKeyMessage.decode(bytes, limits))
                else -> throw ProtocolError.MalformedPacket()
            }
        }
    }
}
