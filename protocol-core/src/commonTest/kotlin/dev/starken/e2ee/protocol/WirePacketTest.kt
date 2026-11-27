package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class WirePacketTest {
    private fun filled(value: Int, size: Int) = ByteArray(size) { value.toByte() }

    private fun packet(
        pn: Long = 2,
        n: Long = 5,
        ct: ByteArray = filled(0xBB, 16),
    ) = WirePacket(1, 1, PacketType.MESSAGE, PublicKeyBytes(filled(0xAA, 32)), pn, n, ct)

    @Test
    fun goldenEncoding() {
        val expected = "010101" + "aa".repeat(32) + "00000002" + "00000005" + "00000010" + "bb".repeat(16)
        assertEquals(expected, packet().encode().toHexString())
        assertEquals(WirePacket.HEADER_SIZE, packet().headerBytes().size)
        assertEquals(43, WirePacket.HEADER_SIZE)
    }

    @Test
    fun roundTrip() {
        val p = packet(pn = 0xFFFF_FFFFL, n = 0x8000_0000L, ct = filled(7, 100))
        assertEquals(p, WirePacket.decode(p.encode()))
    }

    @Test
    fun headerIsPrefixOfEncoding() {
        val p = packet()
        assertContentEquals(p.headerBytes(), p.encode().copyOf(WirePacket.HEADER_SIZE))
    }

    @Test
    fun everyTruncationIsRejected() {
        val encoded = packet().encode()
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.MalformedPacket>("len=$len") { WirePacket.decode(encoded.copyOf(len)) }
        }
    }

    @Test
    fun trailingBytesAreRejected() {
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(packet().encode() + byteArrayOf(0)) }
    }

    @Test
    fun lyingLengthFieldIsRejectedWithoutAllocation() {
        val encoded = packet().encode()
        for (i in 0 until 4) encoded[WirePacket.HEADER_SIZE + i] = 0xFF.toByte()
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(encoded) }
    }

    @Test
    fun unsupportedVersionIsReportedSeparately() {
        val encoded = packet().encode().also { it[0] = 2 }
        val e = assertFailsWith<ProtocolError.UnsupportedVersion> { WirePacket.decode(encoded) }
        assertEquals(2, e.version)
    }

    @Test
    fun unknownTypeAndZeroSuiteAreRejected() {
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(packet().encode().also { it[2] = 9 }) }
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(packet().encode().also { it[1] = 0 }) }
    }

    @Test
    fun oversizedPacketIsRejectedByLimit() {
        val limits = ProtocolLimits(maxPacketBytes = 50)
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(packet().encode(), limits) }
    }

    @Test
    fun ciphertextShorterThanTagIsRejected() {
        assertFailsWith<IllegalArgumentException> { packet(ct = ByteArray(15)) }
        val w = BinaryWriter()
        w.bytes(packet().headerBytes())
        w.lengthPrefixed(ByteArray(15))
        assertFailsWith<ProtocolError.MalformedPacket> { WirePacket.decode(w.toByteArray()) }
    }

    @Test
    fun countersBeyondU32AreRejectedOnEncode() {
        assertFailsWith<IllegalArgumentException> { packet(n = 0x1_0000_0000L) }
        assertFailsWith<IllegalArgumentException> { packet(pn = -1) }
    }
}

class BinaryCodecTest {
    @Test
    fun u32DoesNotSignExtend() {
        val w = BinaryWriter()
        w.u32(0xFFFF_FFFFL)
        assertEquals(0xFFFF_FFFFL, BinaryReader(w.toByteArray()).u32())
    }

    @Test
    fun scalarsRoundTrip() {
        val w = BinaryWriter(1)
        w.u8(255)
        w.u16(0xABCD)
        w.u64(Long.MAX_VALUE)
        w.lengthPrefixed(byteArrayOf(1, 2, 3))
        val r = BinaryReader(w.toByteArray())
        assertEquals(255, r.u8())
        assertEquals(0xABCD, r.u16())
        assertEquals(Long.MAX_VALUE, r.u64())
        assertContentEquals(byteArrayOf(1, 2, 3), r.lengthPrefixed(10))
        r.requireFullyConsumed()
    }

    @Test
    fun lengthPrefixRespectsMaximum() {
        val w = BinaryWriter()
        w.lengthPrefixed(ByteArray(5))
        assertFailsWith<ProtocolError.MalformedPacket> { BinaryReader(w.toByteArray()).lengthPrefixed(4) }
    }

    @Test
    fun u64WithHighBitIsMalformed() {
        assertFailsWith<ProtocolError.MalformedPacket> { BinaryReader(ByteArray(8) { 0xFF.toByte() }).u64() }
    }
}
