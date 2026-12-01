package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.storage.AeadAtRestProtector
import dev.starken.e2ee.protocol.storage.BlobBackend
import dev.starken.e2ee.protocol.storage.CachingBlobStore
import dev.starken.e2ee.protocol.storage.FakeBlobBackend
import dev.starken.e2ee.protocol.storage.PersistentIdentityKeyStore
import dev.starken.e2ee.protocol.storage.PersistentState
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Протоколът от край до край върху ОБЩ код: изпълнява се на JVM (JCA) и на Wasm (libsodium). Ако минава и на двете
 * места, engine-ът, форматите и сторидж логиката работят еднакво в браузъра и на backend-а.
 */
class CrossPlatformEngineTest {
    private val now = 1_800_000_000_000L

    private class Peer(suite: CryptoSuite, val address: PeerAddress, private val registrationId: Int, private val clock: Long) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate(suite)
        val identityStore = InMemoryIdentityKeyStore(address, identity, registrationId)
        val preKeyStore = InMemoryPreKeyStore()
        val engine = ProtocolEngine(
            suite, identityStore, preKeyStore, InMemorySessionStore(), InMemorySkippedKeyCache(ProtocolLimits.DEFAULT), { clock },
        )
        private val factory = PreKeyFactory(suite)
        private var nextId = 1

        suspend fun bundle(): PreKeyBundle {
            val id = nextId++
            val spk = factory.generateSignedPreKey(identity, address, registrationId, id, clock)
            preKeyStore.storeSignedPreKey(spk)
            val otp = factory.generateOneTimePreKeys(id, 1)
            preKeyStore.storeOneTimePreKeys(otp)
            return factory.buildBundle(address, registrationId, identity, spk, otp.single())
        }
    }

    private fun msg(s: String) = s.encodeToByteArray()
    private fun txt(b: ByteArray) = b.decodeToString()

    private suspend fun handshake(alice: Peer, bob: Peer) {
        alice.engine.establishSession(bob.address, bob.bundle())
        assertEquals("first", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("first")))))
        assertEquals("reply", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("reply")))))
    }

    @Test
    fun conversationFromBundleThroughTheRatchet() = runTest {
        val suite = testCryptoSuite()
        val alice = Peer(suite, PeerAddress("alice", 1), 11, now)
        val bob = Peer(suite, PeerAddress("bob", 2), 22, now)
        val established = alice.engine.establishSession(bob.address, bob.bundle())
        assertEquals(TrustDecision.FIRST_USE, established.trust)

        val first = alice.engine.encrypt(bob.address, msg("hi bob"))
        assertEquals(2, first[2].toInt()) // PREKEY_MESSAGE
        assertEquals("hi bob", txt(bob.engine.decrypt(alice.address, first)))
        assertEquals(0, bob.preKeyStore.oneTimePreKeyCount())

        repeat(4) { i ->
            assertEquals("b$i", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b$i")))))
            assertEquals("a$i", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("a$i")))))
        }
    }

    @Test
    fun outOfOrderLostAndLateMessages() = runTest {
        val suite = testCryptoSuite()
        val alice = Peer(suite, PeerAddress("alice", 1), 11, now)
        val bob = Peer(suite, PeerAddress("bob", 2), 22, now)
        handshake(alice, bob)

        val m = (0 until 5).map { alice.engine.encrypt(bob.address, msg("m$it")) }
        for (i in listOf(2, 0, 4, 1, 3)) assertEquals("m$i", txt(bob.engine.decrypt(alice.address, m[i])))
        assertFailsWith<ProtocolError.ReplayDetected> { bob.engine.decrypt(alice.address, m[2]) }

        // ново DH ratchet с неполучени съобщения от старата верига
        val late = alice.engine.encrypt(bob.address, msg("late"))
        assertEquals("b", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b")))))
        val next = alice.engine.encrypt(bob.address, msg("next"))
        assertEquals("next", txt(bob.engine.decrypt(alice.address, next)))
        assertEquals("late", txt(bob.engine.decrypt(alice.address, late)))
    }

    @Test
    fun aTamperedPacketChangesNothing() = runTest {
        val suite = testCryptoSuite()
        val alice = Peer(suite, PeerAddress("alice", 1), 11, now)
        val bob = Peer(suite, PeerAddress("bob", 2), 22, now)
        alice.engine.establishSession(bob.address, bob.bundle())
        val first = alice.engine.encrypt(bob.address, msg("hi"))
        val tampered = first.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }

        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { bob.engine.decrypt(alice.address, tampered) }
        assertEquals(1, bob.preKeyStore.oneTimePreKeyCount())
        assertEquals("hi", txt(bob.engine.decrypt(alice.address, first)))
    }

    /** Устройство върху шифрован сторидж с кеш в паметта и асинхронен backend (както в браузъра). */
    private class PersistentPeer(
        val address: PeerAddress,
        val state: PersistentState,
        val identityStore: PersistentIdentityKeyStore,
        val engine: ProtocolEngine,
        private val suite: CryptoSuite,
        private val clock: Long,
    ) {
        suspend fun bundle(): PreKeyBundle {
            val factory = PreKeyFactory(suite)
            val identity = identityStore.getLocalIdentity()
            val registrationId = identityStore.getRegistrationId()
            val spk = factory.generateSignedPreKey(identity, address, registrationId, 1, clock)
            state.preKeys.storeSignedPreKey(spk)
            val otp = factory.generateOneTimePreKeys(1, 1)
            state.preKeys.storeOneTimePreKeys(otp)
            return factory.buildBundle(address, registrationId, identity, spk, otp.single())
        }

        companion object {
            suspend fun open(
                suite: CryptoSuite,
                address: PeerAddress,
                registrationId: Int,
                backend: BlobBackend,
                master: SecretBytes,
                clock: Long,
            ): PersistentPeer {
                val blobs = CachingBlobStore.open(backend) // "стартиране": кешът се зарежда от backend-а
                val protector = AeadAtRestProtector(suite, master)
                val identityStore = PersistentIdentityKeyStore.open(blobs, protector, address, registrationId) {
                    IdentityKeyPair.generate(suite)
                }
                val state = PersistentState(blobs, protector) { clock }
                val engine = ProtocolEngine(suite, identityStore, state.preKeys, state.sessions, state.skippedKeys, { clock })
                return PersistentPeer(address, state, identityStore, engine, suite, clock)
            }
        }
    }

    @Test
    fun theConversationSurvivesRestartsOnEncryptedCachedStorage() = runTest {
        val suite = testCryptoSuite()
        val aliceBackend = FakeBlobBackend()
        val bobBackend = FakeBlobBackend()
        val aliceMaster = AeadAtRestProtector.generateMasterKey(suite)
        val bobMaster = AeadAtRestProtector.generateMasterKey(suite)
        val aliceAddress = PeerAddress("alice", 1)
        val bobAddress = PeerAddress("bob", 2)

        var alice = PersistentPeer.open(suite, aliceAddress, 11, aliceBackend, aliceMaster, now)
        var bob = PersistentPeer.open(suite, bobAddress, 22, bobBackend, bobMaster, now)
        val aliceKeys = alice.identityStore.getLocalIdentity().publicKeys
        alice.engine.establishSession(bobAddress, bob.bundle())
        assertEquals("first", txt(bob.engine.decrypt(aliceAddress, alice.engine.encrypt(bobAddress, msg("first")))))
        assertEquals("reply", txt(alice.engine.decrypt(bobAddress, bob.engine.encrypt(aliceAddress, msg("reply")))))

        val m = (0 until 3).map { alice.engine.encrypt(bobAddress, msg("m$it")) }
        assertEquals("m2", txt(bob.engine.decrypt(aliceAddress, m[2]))) // m0, m1 са пропуснати и записани

        // рестарт на двете страни
        alice = PersistentPeer.open(suite, aliceAddress, 11, aliceBackend, aliceMaster, now)
        bob = PersistentPeer.open(suite, bobAddress, 22, bobBackend, bobMaster, now)
        assertEquals(aliceKeys, alice.identityStore.getLocalIdentity().publicKeys)
        assertEquals("m0", txt(bob.engine.decrypt(aliceAddress, m[0])))
        assertEquals("m1", txt(bob.engine.decrypt(aliceAddress, m[1])))
        assertEquals("after", txt(alice.engine.decrypt(bobAddress, bob.engine.encrypt(aliceAddress, msg("after")))))
    }

    @Test
    fun aNewDeviceReceivesTheSharedIdentity() = runTest {
        val suite = testCryptoSuite()
        val identity = IdentityKeyPair.generate(suite)
        DeviceLinkInitiator(suite).start(now).use { session ->
            val envelope = ProvisioningEnvelope.decode(
                DeviceLinkAuthorizer(suite).authorize(session.request, identity, PeerAddress("alice", 1), 2, now + 1_000).encode(),
            )
            val linked = session.accept(envelope)
            assertEquals(PeerAddress("alice", 2), linked.address)
            assertEquals(identity.publicKeys, linked.identity.publicKeys)
        }
    }
}
