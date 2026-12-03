package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.MlKem768KeyPair
import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.DeviceInfo
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.IdentityPublicKeys
import dev.starken.e2ee.protocol.OneTimePreKeyRecord
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyRecord
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PendingPreKey
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.RatchetChain
import dev.starken.e2ee.protocol.SessionRecord
import dev.starken.e2ee.protocol.SessionState
import dev.starken.e2ee.protocol.SignedPreKeyRecord
import dev.starken.e2ee.protocol.peerAddress
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StateCodecTest {
    private fun bytes(b: Int, n: Int = 32) = ByteArray(n) { b.toByte() }
    private fun key(b: Int) = PublicKeyBytes(bytes(b))
    private fun secret(b: Int) = SecretBytes.adopt(bytes(b))

    private fun state(id: String, full: Boolean) = SessionState(
        sessionId = id,
        remote = PeerAddress("bob", 2),
        remoteRegistrationId = 22,
        localIdentityDhKey = key(1),
        remoteIdentityDhKey = key(2),
        baseKey = if (full) key(3) else null,
        rootKey = secret(4),
        dhSelf = KeyPairBytes(secret(5), key(6)),
        dhRemote = if (full) key(7) else null,
        sendChain = if (full) RatchetChain(secret(8), 3) else null,
        recvChain = if (full) RatchetChain(secret(9), 5) else null,
        previousSendChainLength = 11,
        pending = if (full) PendingPreKey(
            key(10), 4, 12, bytes(13, 64), 77, 14,
            bytes(15, MlKem768Encapsulation.CIPHERTEXT_SIZE),
        ) else null,
    )

    private fun record() = SessionRecord(state("aa11", full = true), listOf(state("bb22", full = false), state("cc33", full = true)))

    @Test
    fun sessionRecordRoundTrips() {
        val encoded = StateCodec.encodeSessionRecord(record())
        val decoded = StateCodec.decodeSessionRecord(encoded)
        assertContentEquals(encoded, StateCodec.encodeSessionRecord(decoded))

        assertEquals(listOf("bb22", "cc33"), decoded.previous.map { it.sessionId })
        val current = decoded.current
        assertEquals(PeerAddress("bob", 2), current.remote)
        assertEquals(3L, current.sendChain?.counter)
        assertEquals(5L, current.recvChain?.counter)
        assertEquals(11L, current.previousSendChainLength)
        assertEquals(12, current.pending?.oneTimePreKeyId)
        assertEquals(14, current.pending?.oneTimeMlKemPreKeyId)
        assertContentEquals(
            bytes(15, MlKem768Encapsulation.CIPHERTEXT_SIZE),
            checkNotNull(current.pending?.oneTimeMlKemCiphertext),
        )
        assertEquals(key(7), current.dhRemote)
        assertTrue(current.rootKey.constantTimeEquals(secret(4)))
        assertNull(decoded.previous[0].baseKey)
        assertNull(decoded.previous[0].sendChain)
        assertNull(decoded.previous[0].pending)
    }

    @Test
    fun everyTruncationIsAStorageError() {
        val encoded = StateCodec.encodeSessionRecord(record())
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.StorageError>("len=$len") { StateCodec.decodeSessionRecord(encoded.copyOf(len)) }
        }
    }

    @Test
    fun trailingBytesAndUnknownVersionAreRejected() {
        val encoded = StateCodec.encodeSessionRecord(record())
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeSessionRecord(encoded + byteArrayOf(0)) }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeSessionRecord(encoded.copyOf().also { it[0] = 3 }) }
    }

    @Test
    fun versionOneSessionWithPendingPreKeyRemainsReadable() {
        val w = dev.starken.e2ee.protocol.BinaryWriter()
        w.u8(1)
        w.lengthPrefixed("legacy".encodeToByteArray())
        w.peerAddress(PeerAddress("bob", 2))
        w.u32(22)
        w.bytes(bytes(1))
        w.bytes(bytes(2))
        w.u8(1)
        w.bytes(bytes(3))
        w.bytes(bytes(4))
        w.bytes(bytes(5))
        w.bytes(bytes(6))
        w.u8(0)
        w.u8(0)
        w.u8(0)
        w.u64(11)
        w.u8(1)
        w.bytes(bytes(10))
        w.u32(4)
        w.u8(1)
        w.u32(12)
        w.bytes(bytes(13, 64))
        w.u32(77)
        w.u16(0)

        val decoded = StateCodec.decodeSessionRecord(w.toByteArray())
        assertEquals("legacy", decoded.current.sessionId)
        assertEquals(12, decoded.current.pending?.oneTimePreKeyId)
        assertNull(decoded.current.pending?.oneTimeMlKemPreKeyId)
    }

    @Test
    fun signedPreKeyGoldenEncoding() {
        val record = SignedPreKeyRecord(7, KeyPairBytes(secret(0x11), key(0x22)), 1_700_000_000_000L, bytes(0x33, 64))
        val expected = "01" + "00000007" + "11".repeat(32) + "22".repeat(32) + "0000018bcfe56800" + "33".repeat(64)
        assertEquals(expected, StateCodec.encodeSignedPreKey(record).toHexString())

        val decoded = StateCodec.decodeSignedPreKey(StateCodec.encodeSignedPreKey(record))
        assertEquals(7, decoded.id)
        assertEquals(1_700_000_000_000L, decoded.timestampMillis)
        assertTrue(decoded.keyPair.privateKey.constantTimeEquals(secret(0x11)))
        assertContentEquals(bytes(0x33, 64), decoded.signature)
    }

    @Test
    fun oneTimePreKeyIdentityAndDevicesRoundTrip() {
        val otp = OneTimePreKeyRecord(9, KeyPairBytes(secret(1), key(2)))
        val otpBytes = StateCodec.encodeOneTimePreKey(otp)
        assertContentEquals(otpBytes, StateCodec.encodeOneTimePreKey(StateCodec.decodeOneTimePreKey(otpBytes)))

        val pair = IdentityKeyPair(KeyPairBytes(secret(3), key(4)), KeyPairBytes(secret(5), key(6)))
        val pairBytes = StateCodec.encodeIdentityPair(pair)
        val decodedPair = StateCodec.decodeIdentityPair(pairBytes)
        assertEquals(pair.publicKeys, decodedPair.publicKeys)
        assertTrue(decodedPair.dh.privateKey.constantTimeEquals(secret(5)))

        val local = StateCodec.encodeLocalIdentity(PeerAddress("alice", 1), 11, pair)
        val decodedLocal = StateCodec.decodeLocalIdentity(local)
        assertEquals(PeerAddress("alice", 1), decodedLocal.address)
        assertEquals(11, decodedLocal.registrationId)
        assertEquals(pair.publicKeys, decodedLocal.identity.publicKeys)

        val remote = IdentityPublicKeys(key(7), key(8))
        assertEquals(remote, StateCodec.decodeRemoteIdentity(StateCodec.encodeRemoteIdentity(remote)))

        val devices = listOf(DeviceInfo(2, 22), DeviceInfo(3, 33))
        assertEquals(devices, StateCodec.decodeDevices(StateCodec.encodeDevices(devices)))
    }

    @Test
    fun oneTimeMlKemPreKeyRoundTripsWithTheFullPrivateKey() {
        val record = OneTimeMlKemPreKeyRecord(
            19,
            MlKem768KeyPair(
                MlKem768PublicKey(bytes(2, MlKem768PublicKey.PUBLIC_KEY_SIZE)),
                SecretBytes.adopt(bytes(1, MlKem768KeyPair.PRIVATE_KEY_SIZE)),
            ),
        )
        val encoded = StateCodec.encodeOneTimeMlKemPreKey(record)
        val decoded = StateCodec.decodeOneTimeMlKemPreKey(encoded)
        assertContentEquals(encoded, StateCodec.encodeOneTimeMlKemPreKey(decoded))
        assertEquals(record.id, decoded.id)
        assertTrue(record.keyPair.privateKey.constantTimeEquals(decoded.keyPair.privateKey))
    }

    @Test
    fun smallRecordsRejectTruncationAndTrailingBytes() {
        val encodedPair = StateCodec.encodeIdentityPair(IdentityKeyPair(KeyPairBytes(secret(3), key(4)), KeyPairBytes(secret(5), key(6))))
        for (len in 0 until encodedPair.size) {
            assertFailsWith<ProtocolError.StorageError>("len=$len") { StateCodec.decodeIdentityPair(encodedPair.copyOf(len)) }
        }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeIdentityPair(encodedPair + byteArrayOf(0)) }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeDevices(byteArrayOf(1, 0, 5)) }
    }
}
