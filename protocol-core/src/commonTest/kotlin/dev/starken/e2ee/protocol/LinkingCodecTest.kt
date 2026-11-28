package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class LinkingCodecTest {
    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })
    private val request = LinkingRequest(1, 1, key(7), ByteArray(16) { 3 }, 1_700_000_000_000L)
    private val envelope = ProvisioningEnvelope(1, 1, key(8), ByteArray(40) { 5 })

    @Test
    fun requestHasFixedGoldenLayout() {
        val expected = "0101" + "07".repeat(32) + "03".repeat(16) + "0000018bcfe56800"
        assertEquals(expected, request.encode().toHexString())
        assertEquals(LinkingRequest.ENCODED_SIZE, request.encode().size)
    }

    @Test
    fun requestRoundTripAndStrictness() {
        assertContentEquals(request.encode(), LinkingRequest.decode(request.encode()).encode())
        val encoded = request.encode()
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.MalformedPacket>("len=$len") { LinkingRequest.decode(encoded.copyOf(len)) }
        }
        assertFailsWith<ProtocolError.MalformedPacket> { LinkingRequest.decode(encoded + byteArrayOf(0)) }
        val e = assertFailsWith<ProtocolError.UnsupportedVersion> { LinkingRequest.decode(encoded.copyOf().also { it[0] = 9 }) }
        assertEquals(9, e.version)
    }

    @Test
    fun envelopeRoundTripAndStrictness() {
        assertContentEquals(envelope.encode(), ProvisioningEnvelope.decode(envelope.encode()).encode())
        val encoded = envelope.encode()
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.MalformedPacket>("len=$len") { ProvisioningEnvelope.decode(encoded.copyOf(len)) }
        }
        assertFailsWith<ProtocolError.MalformedPacket> { ProvisioningEnvelope.decode(encoded + byteArrayOf(0)) }
        assertFailsWith<ProtocolError.MalformedPacket> {
            ProvisioningEnvelope.decode(ByteArray(ProvisioningEnvelope.MAX_ENCODED_BYTES + 1))
        }
    }

    @Test
    fun ciphertextShorterThanTagIsRejected() {
        assertFailsWith<IllegalArgumentException> { ProvisioningEnvelope(1, 1, key(1), ByteArray(15)) }
        val w = BinaryWriter()
        w.u8(1)
        w.u8(1)
        w.bytes(ByteArray(32))
        w.lengthPrefixed(ByteArray(15))
        assertFailsWith<ProtocolError.MalformedPacket> { ProvisioningEnvelope.decode(w.toByteArray()) }
    }
}
