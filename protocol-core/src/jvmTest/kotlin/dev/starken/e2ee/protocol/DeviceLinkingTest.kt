package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class DeviceLinkingTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val initiator = DeviceLinkInitiator(suite)
    private val authorizer = DeviceLinkAuthorizer(suite)
    private val primary = PeerAddress("alice", 1)
    private val identity = IdentityKeyPair.generate(suite)
    private val now = 1_800_000_000_000L

    private fun envelopeFor(session: LinkingSession, at: Long = now + 1_000, assigned: Int = 2): ProvisioningEnvelope {
        val request = LinkingRequest.decode(session.request.encode()) // през wire (QR)
        return ProvisioningEnvelope.decode(authorizer.authorize(request, identity, primary, assigned, at).encode())
    }

    @Test
    fun newDeviceReceivesTheSharedIdentity() {
        initiator.start(now).use { session ->
            val linked = session.accept(envelopeFor(session))
            assertEquals(PeerAddress("alice", 2), linked.address)
            assertEquals(identity.publicKeys, linked.identity.publicKeys)

            // прехвърлените частни ключове наистина работят с оригиналните публични
            val msg = "hello".encodeToByteArray()
            val domain = DomainContext(1, "test/check")
            val sig = suite.signer.sign(linked.identity.signing.privateKey, msg, domain)
            assertTrue(suite.verifier.verify(identity.signing.publicKey, msg, sig, domain))
            val peer = suite.keyAgreement.generateKeyPair()
            assertTrue(
                suite.keyAgreement.agree(linked.identity.dh.privateKey, peer.publicKey)
                    .constantTimeEquals(suite.keyAgreement.agree(peer.privateKey, identity.dh.publicKey)),
            )
        }
    }

    @Test
    fun anEavesdroppingDeviceCannotDecrypt() {
        initiator.start(now).use { real ->
            initiator.start(now).use { eavesdropper ->
                val envelope = envelopeFor(real)
                assertFailsWith<ProtocolError.ProvisioningFailed> { eavesdropper.accept(envelope) }
            }
        }
    }

    @Test
    fun tamperedEnvelopesAreRejectedAndSessionStaysUsable() {
        initiator.start(now).use { session ->
            val good = envelopeFor(session)
            val flipped = good.ciphertext.also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                session.accept(ProvisioningEnvelope(1, good.suiteId, good.senderEphemeralKey, flipped))
            }
            val otherSender = suite.keyAgreement.generateKeyPair().publicKey
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                session.accept(ProvisioningEnvelope(1, good.suiteId, otherSender, good.ciphertext))
            }
            // верният плик още се приема
            assertEquals(identity.publicKeys, session.accept(good).identity.publicKeys)
        }
    }

    @Test
    fun sessionIsSingleUse() {
        initiator.start(now).use { session ->
            val envelope = envelopeFor(session)
            session.accept(envelope)
            assertFailsWith<IllegalStateException> { session.accept(envelope) }
        }
        val closed = initiator.start(now)
        val envelope = envelopeFor(closed)
        closed.close()
        assertFailsWith<IllegalStateException> { closed.accept(envelope) }
    }

    @Test
    fun staleAndFutureRequestsAreRefused() {
        initiator.start(now).use { session ->
            val request = session.request
            authorizer.authorize(request, identity, primary, 2, now + 5L * 60 * 1000) // точно на границата
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                authorizer.authorize(request, identity, primary, 2, now + 5L * 60 * 1000 + 1)
            }
            authorizer.authorize(request, identity, primary, 2, now - 60_000)
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                authorizer.authorize(request, identity, primary, 2, now - 60_001)
            }
        }
    }

    @Test
    fun foreignSuiteAndLowOrderKeysAreRefused() {
        val linkId = ByteArray(16) { 1 }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorizer.authorize(
                LinkingRequest(1, 2, suite.keyAgreement.generateKeyPair().publicKey, linkId, now), identity, primary, 2, now,
            )
        }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorizer.authorize(
                LinkingRequest(1, suite.suiteId, PublicKeyBytes(ByteArray(32)), linkId, now), identity, primary, 2, now,
            )
        }
    }

    @Test
    fun assignedDeviceIdMustDifferFromThePrimary() {
        initiator.start(now).use { session ->
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, identity, primary, 1, now) }
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, identity, primary, -1, now) }
        }
    }

    @Test
    fun inconsistentIdentityIsDetected() {
        val other = IdentityKeyPair.generate(suite)
        identity.verifyConsistency(suite) // валидната двойка минава
        val badSigning = IdentityKeyPair(KeyPairBytes(identity.signing.privateKey, other.signing.publicKey), identity.dh)
        val badDh = IdentityKeyPair(identity.signing, KeyPairBytes(identity.dh.privateKey, other.dh.publicKey))
        assertFailsWith<ProtocolError.ProvisioningFailed> { badSigning.verifyConsistency(suite) }
        assertFailsWith<ProtocolError.ProvisioningFailed> { badDh.verifyConsistency(suite) }
    }
}
