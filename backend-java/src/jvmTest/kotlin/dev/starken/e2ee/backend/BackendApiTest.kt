package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.LinkingRequest
import dev.starken.e2ee.protocol.PacketType
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyFactory
import dev.starken.e2ee.protocol.PreKeyMessage
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProvisioningEnvelope
import dev.starken.e2ee.protocol.WirePacket
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class BackendApiTest {
    private val now = 1_800_000_000_000L
    private val address = PeerAddress("bob", 2)
    private val identity = IdentityKeyPair.generate(JvmCryptoSuite.create())
    private val verifier = BundleVerifier()

    private fun bundleBytes(
        kind: AeadKind = AeadKind.AES_256_GCM,
        ts: Long = now,
        who: IdentityKeyPair = identity,
    ): ByteArray {
        val suite = JvmCryptoSuite.create(kind)
        val factory = PreKeyFactory(suite)
        val spk = factory.generateSignedPreKey(who, address, 22, 7, ts)
        return factory.buildBundle(address, 22, who, spk, null).encode()
    }

    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })

    @Test
    fun acceptsValidBundlesOfBothSuites() {
        for (kind in AeadKind.entries) {
            val verified = verifier.verifyUpload(bundleBytes(kind), "bob", 2, now)
            assertEquals("bob", verified.userId)
            assertEquals(2, verified.deviceId)
            assertEquals(22, verified.registrationId)
            assertEquals(7, verified.signedPreKeyId)
            assertNull(verified.oneTimePreKeyId)
            assertContentEquals(identity.signing.publicKey.copyBytes(), verified.identitySigningKey)
        }
    }

    @Test
    fun rejectsABundleForAnotherAccountOrDevice() {
        assertFailsWith<ProtocolError.HandshakeFailed> { verifier.verifyUpload(bundleBytes(), "mallory", 2, now) }
        assertFailsWith<ProtocolError.HandshakeFailed> { verifier.verifyUpload(bundleBytes(), "bob", 3, now) }
    }

    @Test
    fun rejectsTamperedAndUnsupportedBundles() {
        val original = PreKeyBundle.decode(bundleBytes())
        val tampered = PreKeyBundle(
            original.version, original.suiteId, original.address, original.registrationId + 1,
            original.identitySigningKey, original.identityDhKey, original.signedPreKeyId, original.signedPreKey,
            original.signedPreKeyTimestampMillis, original.signedPreKeySignature,
        ).encode()
        assertFailsWith<ProtocolError.InvalidSignature> { verifier.verifyUpload(tampered, "bob", 2, now) }

        val unsupportedSuite = bundleBytes().also { it[1] = 9 }
        assertFailsWith<ProtocolError.HandshakeFailed> { verifier.verifyUpload(unsupportedSuite, "bob", 2, now) }
        assertFailsWith<ProtocolError.MalformedPacket> { verifier.verifyUpload(bundleBytes().copyOf(10), "bob", 2, now) }

        val onlyChaCha = BundleVerifier(listOf(2))
        assertFailsWith<ProtocolError.HandshakeFailed> { onlyChaCha.verifyUpload(bundleBytes(AeadKind.AES_256_GCM), "bob", 2, now) }
        onlyChaCha.verifyUpload(bundleBytes(AeadKind.CHACHA20_POLY1305), "bob", 2, now)
    }

    @Test
    fun rejectsStaleSignedPreKeys() {
        val stale = bundleBytes(ts = now - 31L * 24 * 60 * 60 * 1000)
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { verifier.verifyUpload(stale, "bob", 2, now) }
    }

    @Test
    fun pinnedIdentityMustMatch() {
        val bytes = bundleBytes()
        verifier.verifyUpload(bytes, "bob", 2, now, identity.signing.publicKey.copyBytes(), identity.dh.publicKey.copyBytes())
        verifier.verifyUpload(bytes, "bob", 2, now, null, null)

        val other = IdentityKeyPair.generate(JvmCryptoSuite.create())
        assertFailsWith<ProtocolError.UntrustedIdentity> {
            verifier.verifyUpload(bytes, "bob", 2, now, other.signing.publicKey.copyBytes(), null)
        }
        assertFailsWith<ProtocolError.UntrustedIdentity> {
            verifier.verifyUpload(bytes, "bob", 2, now, null, other.dh.publicKey.copyBytes())
        }
    }

    @Test
    fun assemblerAddsAnUnsignedOneTimePreKeyAndTheResultStillVerifies() {
        val suite = JvmCryptoSuite.create()
        val otp = suite.keyAgreement.generateKeyPair().publicKey
        val assembled = BundleAssembler.withOneTimePreKey(bundleBytes(), 55, otp.copyBytes())

        val decoded = PreKeyBundle.decode(assembled)
        assertEquals(55, decoded.oneTimePreKeyId)
        assertEquals(otp, decoded.oneTimePreKey)
        assertEquals(55, verifier.verifyUpload(assembled, "bob", 2, now).oneTimePreKeyId)
    }

    @Test
    fun assemblerRejectsBadKeysAndBundlesThatAlreadyHaveOne() {
        val suite = JvmCryptoSuite.create()
        assertFailsWith<ProtocolError.InvalidPublicKey> { BundleAssembler.withOneTimePreKey(bundleBytes(), 1, ByteArray(32)) }
        assertFailsWith<ProtocolError.MalformedPacket> { BundleAssembler.withOneTimePreKey(bundleBytes(), 1, ByteArray(31)) }

        val withOtp = BundleAssembler.withOneTimePreKey(bundleBytes(), 1, suite.keyAgreement.generateKeyPair().publicKey.copyBytes())
        assertFailsWith<IllegalArgumentException> {
            BundleAssembler.withOneTimePreKey(withOtp, 2, suite.keyAgreement.generateKeyPair().publicKey.copyBytes())
        }

        @Test
        fun signedOneTimeMlKemPreKeysAreValidatedAndAssembledIntoVersionTwoBundles() {
            val suite = JvmCryptoSuite.create()
            val factory = PreKeyFactory(suite)
            val record = factory.generateOneTimeMlKemPreKeys(91, 1).single()
            try {
                val upload = factory.signOneTimeMlKemPreKey(identity, address, 22, record)
                verifier.verifyOneTimeMlKemPreKeyUpload(
                    suite.suiteId, "bob", 2, 22,
                    identity.signing.publicKey.copyBytes(), identity.dh.publicKey.copyBytes(), upload,
                )
                val assembled = BundleAssembler.withOneTimeMlKemPreKey(bundleBytes(), upload)
                val bundle = PreKeyBundle.decode(assembled)
                assertEquals(2, bundle.version)
                assertEquals(91, bundle.oneTimeMlKemPreKeyId)
                assertEquals(91, verifier.verifyUpload(assembled, "bob", 2, now).oneTimeMlKemPreKeyId)

                val withClassical = BundleAssembler.withOneTimePreKey(
                    assembled, 55, suite.keyAgreement.generateKeyPair().publicKey.copyBytes(),
                )
                val both = PreKeyBundle.decode(withClassical)
                assertEquals(55, both.oneTimePreKeyId)
                assertEquals(91, both.oneTimeMlKemPreKeyId)
                verifier.verifyUpload(withClassical, "bob", 2, now)

                val badUpload = dev.starken.e2ee.protocol.OneTimeMlKemPreKeyUpload(
                    upload.id, upload.publicKey, upload.signature.also { it[0] = (it[0].toInt() xor 1).toByte() },
                )
                assertFailsWith<ProtocolError.InvalidSignature> {
                    verifier.verifyOneTimeMlKemPreKeyUpload(
                        suite.suiteId, "bob", 2, 22,
                        identity.signing.publicKey.copyBytes(), identity.dh.publicKey.copyBytes(), badUpload,
                    )
                }
            } finally {
                record.close()
            }
        }
    }

    @Test
    fun inspectorClassifiesPacketsWithoutSecrets() {
        val inner = WirePacket(1, 1, PacketType.MESSAGE, key(9), 0, 3, ByteArray(20) { 4 })
        val message = PacketInspector.inspect(inner.encode())
        assertEquals(PacketKind.MESSAGE, message.kind)
        assertEquals(1, message.suiteId)
        assertNull(message.senderUserId)

        val preKey = PreKeyMessage(1, 1, PeerAddress("alice", 1), 77, key(1), key(2), key(3), 5, null, ByteArray(64), inner).encode()
        val info = PacketInspector.inspect(preKey)
        assertEquals(PacketKind.PREKEY_MESSAGE, info.kind)
        assertEquals("alice", info.senderUserId)
        assertEquals(1, info.senderDeviceId)
        assertEquals(preKey.size, info.sizeBytes)

        assertFailsWith<ProtocolError.MalformedPacket> { PacketInspector.inspect(byteArrayOf(1, 1, 9, 0, 0)) }
        assertFailsWith<ProtocolError.MalformedPacket> { PacketInspector.inspect(inner.encode(), maxPacketBytes = 10) }
    }

    @Test
    fun linkingMessagesAreCheckedStructurally() {
        val request = LinkingRequest(1, 1, key(7), ByteArray(16) { 3 }, now).encode()
        LinkingValidator.checkLinkingRequest(request)
        assertFailsWith<ProtocolError.MalformedPacket> { LinkingValidator.checkLinkingRequest(request.copyOf(10)) }

        val envelope = ProvisioningEnvelope(1, 1, key(8), ByteArray(40) { 5 }).encode()
        LinkingValidator.checkProvisioningEnvelope(envelope)
        assertFailsWith<ProtocolError.MalformedPacket> { LinkingValidator.checkProvisioningEnvelope(envelope + byteArrayOf(0)) }
        assertNotNull(envelope)
    }
}
