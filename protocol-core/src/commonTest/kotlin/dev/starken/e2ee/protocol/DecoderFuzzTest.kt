package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals

class DecoderFuzzTest {
    private fun key(value: Int) = PublicKeyBytes(ByteArray(PublicKeyBytes.SIZE) { value.toByte() })

    private fun fixtures(): List<ByteArray> {
        val ratchet = WirePacket(1, 1, PacketType.MESSAGE, key(1), 0, 0, ByteArray(16) { 2 })
        val signedPreKeyBundle = PreKeyBundle(
            version = ProtocolVersion.V1,
            suiteId = 1,
            address = PeerAddress("bob", 1),
            registrationId = 3,
            identitySigningKey = key(3),
            identityDhKey = key(4),
            signedPreKeyId = 5,
            signedPreKey = key(6),
            signedPreKeyTimestampMillis = 1_700_000_000_000L,
            signedPreKeySignature = ByteArray(64) { 7 },
        )
        val pqBundle = PreKeyBundle(
            version = ProtocolVersion.V2,
            suiteId = 1,
            address = PeerAddress("bob", 1),
            registrationId = 3,
            identitySigningKey = key(3),
            identityDhKey = key(4),
            signedPreKeyId = 5,
            signedPreKey = key(6),
            signedPreKeyTimestampMillis = 1_700_000_000_000L,
            signedPreKeySignature = ByteArray(64) { 7 },
            oneTimeMlKemPreKeyId = 8,
            oneTimeMlKemPreKey = MlKem768PublicKey(ByteArray(MlKem768PublicKey.PUBLIC_KEY_SIZE) { 9 }),
            oneTimeMlKemPreKeySignature = ByteArray(64) { 10 },
        )
        val preKeyMessage = PreKeyMessage(
            version = ProtocolVersion.V1,
            suiteId = 1,
            sender = PeerAddress("alice", 2),
            registrationId = 4,
            identitySigningKey = key(11),
            identityDhKey = key(12),
            ephemeralKey = key(13),
            signedPreKeyId = 14,
            oneTimePreKeyId = null,
            signature = ByteArray(64) { 15 },
            inner = ratchet,
        )
        val pqPreKeyMessage = PreKeyMessage(
            version = ProtocolVersion.V2,
            suiteId = 1,
            sender = PeerAddress("alice", 2),
            registrationId = 4,
            identitySigningKey = key(11),
            identityDhKey = key(12),
            ephemeralKey = key(13),
            signedPreKeyId = 14,
            oneTimePreKeyId = null,
            signature = ByteArray(64) { 15 },
            inner = ratchet,
            oneTimeMlKemPreKeyId = 16,
            oneTimeMlKemCiphertext = ByteArray(1088) { 17 },
        )
        return listOf(
            ratchet.encode(),
            signedPreKeyBundle.encode(),
            pqBundle.encode(),
            preKeyMessage.encode(),
            pqPreKeyMessage.encode(),
            LinkingRequest(1, 1, key(18), ByteArray(16) { 19 }, 1_700_000_000_000L).encode(),
            ProvisioningEnvelope(1, 1, key(20), ByteArray(32) { 21 }).encode(),
        )
    }

    @Test
    fun publicDecodersRejectMalformedInputsWithoutLeakingParserExceptions() {
        val random = Random(0x5EED)
        val inputs = ArrayList<ByteArray>()
        val fixtures = fixtures()
        inputs.addAll(fixtures)

        for (fixture in fixtures) {
            for (offset in fixture.indices step 13) {
                inputs += fixture.copyOf().also { it[offset] = (it[offset].toInt() xor (1 shl (offset and 7))).toByte() }
            }
            for (length in 0 until fixture.size step maxOf(1, fixture.size / 16)) {
                inputs += fixture.copyOf(length)
            }
            inputs += fixture + byteArrayOf(0)
        }

        repeat(1_000) {
            val bytes = ByteArray(random.nextInt(0, 2_049))
            random.nextBytes(bytes)
            inputs += bytes
        }

        for (bytes in inputs) {
            checkDecoder("WirePacket", bytes) { WirePacket.decode(it).encode() }
            checkDecoder("PreKeyBundle", bytes) { PreKeyBundle.decode(it).encode() }
            checkDecoder("PreKeyMessage", bytes) { PreKeyMessage.decode(it).encode() }
            checkDecoder("InboundPacket", bytes) {
                when (val packet = InboundPacket.decode(it)) {
                    is InboundPacket.Message -> packet.packet.encode()
                    is InboundPacket.PreKey -> packet.message.encode()
                }
            }
            checkDecoder("LinkingRequest", bytes) { LinkingRequest.decode(it).encode() }
            checkDecoder("ProvisioningEnvelope", bytes) { ProvisioningEnvelope.decode(it).encode() }
        }
    }

    private inline fun checkDecoder(
        decoder: String,
        input: ByteArray,
        decodeAndEncode: (ByteArray) -> ByteArray,
    ) {
        try {
            assertContentEquals(input, decodeAndEncode(input), "$decoder accepted non-canonical input")
        } catch (_: ProtocolError) {
            // Malformed and unsupported wire inputs must fail through the protocol error API.
        }
    }
}
