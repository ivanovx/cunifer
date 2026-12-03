package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.ProtocolVersion
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class PreKeyBundleCodecTest {
    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })

    private fun bundle(withOtp: Boolean) = PreKeyBundle(
        version = 1,
        suiteId = 1,
        address = PeerAddress("bob", 2),
        registrationId = 77,
        identitySigningKey = key(1),
        identityDhKey = key(2),
        signedPreKeyId = 5,
        signedPreKey = key(3),
        signedPreKeyTimestampMillis = 1_700_000_000_000L,
        signedPreKeySignature = ByteArray(64) { 9 },
        oneTimePreKeyId = if (withOtp) 11 else null,
        oneTimePreKey = if (withOtp) key(4) else null,
    )

    @Test
    fun roundTripWithAndWithoutOneTimePreKey() {
        for (withOtp in listOf(true, false)) {
            val encoded = bundle(withOtp).encode()
            val decoded = PreKeyBundle.decode(encoded)
            assertContentEquals(encoded, decoded.encode())
            assertEquals(PeerAddress("bob", 2), decoded.address)
            assertEquals(withOtp, decoded.oneTimePreKey != null)
            if (!withOtp) assertNull(decoded.oneTimePreKeyId)
        }

        @Test
        fun versionTwoBundleCarriesItsSignedOneTimeMlKemPreKey() {
            val bundle = PreKeyBundle(
                version = ProtocolVersion.V2,
                suiteId = 2,
                address = PeerAddress("bob", 2),
                registrationId = 77,
                identitySigningKey = key(1),
                identityDhKey = key(2),
                signedPreKeyId = 5,
                signedPreKey = key(3),
                signedPreKeyTimestampMillis = 1_700_000_000_000L,
                signedPreKeySignature = ByteArray(64) { 9 },
                oneTimeMlKemPreKeyId = 14,
                oneTimeMlKemPreKey = MlKem768PublicKey(ByteArray(MlKem768PublicKey.PUBLIC_KEY_SIZE) { 6 }),
                oneTimeMlKemPreKeySignature = ByteArray(64) { 7 },
            )
            val encoded = bundle.encode()
            val decoded = PreKeyBundle.decode(encoded)
            assertContentEquals(encoded, decoded.encode())
            assertEquals(ProtocolVersion.V2, decoded.version)
            assertEquals(14, decoded.oneTimeMlKemPreKeyId)
            assertEquals(bundle.oneTimeMlKemPreKey, decoded.oneTimeMlKemPreKey)
            assertContentEquals(bundle.oneTimeMlKemPreKeySignature, decoded.oneTimeMlKemPreKeySignature)
            for (len in 0 until encoded.size) {
                assertFailsWith<ProtocolError.MalformedPacket>("v2 len=$len") {
                    PreKeyBundle.decode(encoded.copyOf(len))
                }
            }
        }

        @Test
        fun versionTwoRequiresTheCompleteMlKemPreKey() {
            assertFailsWith<IllegalArgumentException> {
                PreKeyBundle(
                    version = ProtocolVersion.V2,
                    suiteId = 2,
                    address = PeerAddress("bob", 2),
                    registrationId = 77,
                    identitySigningKey = key(1),
                    identityDhKey = key(2),
                    signedPreKeyId = 5,
                    signedPreKey = key(3),
                    signedPreKeyTimestampMillis = 1_700_000_000_000L,
                    signedPreKeySignature = ByteArray(64) { 9 },
                )
            }
        }
    }

    @Test
    fun everyTruncationIsRejected() {
        val encoded = bundle(true).encode()
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.MalformedPacket>("len=$len") { PreKeyBundle.decode(encoded.copyOf(len)) }
        }
    }

    @Test
    fun trailingBytesAndBadFlagAreRejected() {
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyBundle.decode(bundle(false).encode() + byteArrayOf(0)) }
        val encoded = bundle(false).encode()
        encoded[encoded.size - 1] = 2 // флагът за one-time prekey трябва да е 0 или 1
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyBundle.decode(encoded) }
    }

    @Test
    fun unsupportedVersionAndZeroSuite() {
        val e = assertFailsWith<ProtocolError.UnsupportedVersion> {
            PreKeyBundle.decode(bundle(false).encode().also { it[0] = 3 })
        }
        assertEquals(3, e.version)
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyBundle.decode(bundle(false).encode().also { it[1] = 0 }) }
    }

    @Test
    fun invalidUtf8InAddressIsRejected() {
        val w = BinaryWriter()
        w.u8(1)
        w.u8(1)
        w.lengthPrefixed(byteArrayOf(0xC3.toByte(), 0x28)) // невалидна UTF-8 последователност
        w.u32(1)
        assertFailsWith<ProtocolError.MalformedPacket> { PreKeyBundle.decode(w.toByteArray()) }
    }

    @Test
    fun oversizedInputIsRejectedBeforeParsing() {
        assertFailsWith<ProtocolError.MalformedPacket> {
            PreKeyBundle.decode(ByteArray(PreKeyBundle.MAX_ENCODED_BYTES + 1))
        }
    }
}
