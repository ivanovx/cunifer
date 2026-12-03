package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.ProtocolVersion
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class PreKeyMessageCodecTest {
    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })
    private val inner = WirePacket(1, 1, PacketType.MESSAGE, key(9), 0, 0, ByteArray(20) { 4 })

    private fun message(otp: Int?) = PreKeyMessage(
        1, 1, PeerAddress("alice", 1), 77, key(1), key(2), key(3), 5, otp, ByteArray(64) { 7 }, inner,
    )

    @Test
    fun roundTripWithAndWithoutOneTimePreKey() {
        for (otp in listOf(11, null)) {
            val encoded = message(otp).encode()
            val decoded = PreKeyMessage.decode(encoded)
            assertContentEquals(encoded, decoded.encode())
            assertEquals(otp, decoded.oneTimePreKeyId)
            assertEquals(PeerAddress("alice", 1), decoded.sender)
            assertEquals(inner, decoded.inner)
        }

        @Test
        fun versionTwoMessageCarriesMlKemCiphertextAroundTheVersionOneRatchetPacket() {
            val ciphertext = ByteArray(MlKem768Encapsulation.CIPHERTEXT_SIZE) { 3 }
            val message = PreKeyMessage(
                ProtocolVersion.V2, 1, PeerAddress("alice", 1), 77, key(1), key(2), key(3),
                5, null, ByteArray(64) { 7 }, inner, 14, ciphertext,
            )
            val encoded = message.encode()
            val decoded = PreKeyMessage.decode(encoded)
            assertContentEquals(encoded, decoded.encode())
            assertEquals(ProtocolVersion.V2, decoded.version)
            assertEquals(1, decoded.inner.version)
            assertEquals(14, decoded.oneTimeMlKemPreKeyId)
            assertContentEquals(ciphertext, checkNotNull(decoded.oneTimeMlKemCiphertext))
            for (len in 0 until encoded.size) {
                assertFailsWith<ProtocolError.MalformedPacket>("v2 len=$len") {
                    PreKeyMessage.decode(encoded.copyOf(len))
                }
            }
        }
    }

    @Test
    fun everyTruncationIsRejected() {
        val encoded = message(11).encode()
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.MalformedPacket>("len=$len") { PreKeyMessage.decode(encoded.copyOf(len)) }
        }
    }

    @Test
    fun trailingBytesAndBadFlagAreRejected() {
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyMessage.decode(message(null).encode() + byteArrayOf(0)) }
        // флагът за one-time prekey е на фиксирано място: 3 + (lp userId 4+5) + 4 (deviceId) + 4 (reg) + 96 (ключове) + 4 (spk id)
        val encoded = message(null).encode()
        encoded[3 + 4 + 5 + 4 + 4 + 96 + 4] = 2
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyMessage.decode(encoded) }
    }

    @Test
    fun innerPacketMustMatchVersionAndSuite() {
        assertFailsWith<IllegalArgumentException> {
            PreKeyMessage(1, 2, PeerAddress("a", 1), 1, key(1), key(2), key(3), 1, null, ByteArray(64), inner)
        }
    }

    @Test
    fun dispatcherRoutesByPacketType() {
        assertIs<InboundPacket.PreKey>(InboundPacket.decode(message(11).encode()))
        assertIs<InboundPacket.Message>(InboundPacket.decode(inner.encode()))
        assertFailsWith<ProtocolError.MalformedPacket> { InboundPacket.decode(inner.encode().also { it[2] = 9 }) }
        assertFailsWith<ProtocolError.MalformedPacket> { InboundPacket.decode(byteArrayOf(1, 1)) }
        assertFailsWith<ProtocolError.UnsupportedVersion> { InboundPacket.decode(inner.encode().also { it[0] = 2 }) }
    }

    @Test
    fun aPreKeyHeaderIsNeverAcceptedAsAPlainWirePacket() {
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(inner.encode().also { it[2] = 2 }) }
    }
}
