package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.stream.Stream
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import kotlin.test.assertContentEquals

class CoverageGuidedDecoderFuzzTest {
    @FuzzTest(maxDuration = "15m")
    @MethodSource("seedCorpus")
    fun publicDecodersRejectOrCanonicallyRoundTrip(input: ByteArray) {
        checkDecoder(input) { WirePacket.decode(it).encode() }
        checkDecoder(input) { PreKeyBundle.decode(it).encode() }
        checkDecoder(input) { PreKeyMessage.decode(it).encode() }
        checkDecoder(input) {
            when (val packet = InboundPacket.decode(it)) {
                is InboundPacket.Message -> packet.packet.encode()
                is InboundPacket.PreKey -> packet.message.encode()
            }
        }
        checkDecoder(input) { LinkingRequest.decode(it).encode() }
        checkDecoder(input) { ProvisioningEnvelope.decode(it).encode() }
    }

    private inline fun checkDecoder(input: ByteArray, decodeAndEncode: (ByteArray) -> ByteArray) {
        try {
            assertContentEquals(input, decodeAndEncode(input))
        } catch (_: ProtocolError) {
            // Malformed wire data must be reported through the protocol error API.
        }
    }

    companion object {
        private fun key(value: Int) = PublicKeyBytes(ByteArray(PublicKeyBytes.SIZE) { value.toByte() })

        @JvmStatic
        fun seedCorpus(): Stream<Arguments> {
            val message = WirePacket(1, 1, PacketType.MESSAGE, key(1), 0, 0, ByteArray(16) { 2 })
            val v1Bundle = PreKeyBundle(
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
            val v2Bundle = PreKeyBundle(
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
            val v1Message = PreKeyMessage(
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
                inner = message,
            )
            val v2Message = PreKeyMessage(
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
                inner = message,
                oneTimeMlKemPreKeyId = 16,
                oneTimeMlKemCiphertext = ByteArray(1088) { 17 },
            )
            return Stream.of(
                message.encode(),
                v1Bundle.encode(),
                v2Bundle.encode(),
                v1Message.encode(),
                v2Message.encode(),
                LinkingRequest(1, 1, key(18), ByteArray(16) { 19 }, 1_700_000_000_000L).encode(),
                ProvisioningEnvelope(1, 1, key(20), ByteArray(32) { 21 }).encode(),
            ).map { Arguments.of(it) }
        }
    }
}
