package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SessionLifecycleTest {
    private val now = 1_800_000_000_000L

    private class Node(suite: CryptoSuite, val address: PeerAddress, private val registrationId: Int, private val clock: Long) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate(suite)
        val identityStore = InMemoryIdentityKeyStore(address, identity, registrationId)
        val preKeyStore = InMemoryPreKeyStore()
        val sessionStore = InMemorySessionStore()
        val skippedKeys = InMemorySkippedKeyCache(ProtocolLimits.DEFAULT)
        val engine = ProtocolEngine(suite, identityStore, preKeyStore, sessionStore, skippedKeys, { clock })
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

    private suspend fun handshake(alice: Node, bob: Node) {
        alice.engine.establishSession(bob.address, bob.bundle())
        assertEquals("first", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("first")))))
        assertEquals("reply", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("reply")))))
    }

    @Test
    fun resettingASessionAllowsAFreshStart() = runTest {
        val suite = testCryptoSuite()
        val alice = Node(suite, PeerAddress("alice", 1), 11, now)
        val bob = Node(suite, PeerAddress("bob", 2), 22, now)
        handshake(alice, bob)

        alice.engine.resetSession(bob.address)
        assertFalse(alice.engine.hasSession(bob.address))
        assertFailsWith<ProtocolError.SessionNotFound> { alice.engine.encrypt(bob.address, msg("x")) }

        // нов handshake; Боб приема новата сесия, старата му остава в архива
        alice.engine.establishSession(bob.address, bob.bundle())
        assertEquals("again", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("again")))))
        assertEquals("ok", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("ok")))))
    }

    @Test
    fun resettingASessionDropsItsSkippedKeys() = runTest {
        val suite = testCryptoSuite()
        val alice = Node(suite, PeerAddress("alice", 1), 11, now)
        val bob = Node(suite, PeerAddress("bob", 2), 22, now)
        handshake(alice, bob)
        val m = (0 until 3).map { alice.engine.encrypt(bob.address, msg("m$it")) }
        assertEquals("m2", txt(bob.engine.decrypt(alice.address, m[2]))) // m0, m1 са в кеша

        val sessionId = bob.sessionStore.load(alice.address)!!.use { it.current.sessionId }
        val keyId = (InboundPacket.decode(m[2]) as InboundPacket.Message).packet.ratchetKey.copyBytes()
        assertTrue(bob.skippedKeys.get(sessionId, keyId, 0) != null)

        bob.engine.resetSession(alice.address)
        assertEquals(null, bob.skippedKeys.get(sessionId, keyId, 0))
        assertFailsWith<ProtocolError.SessionNotFound> { bob.engine.decrypt(alice.address, m[0]) }
    }

    @Test
    fun resettingWithoutASessionIsHarmless() = runTest {
        val suite = testCryptoSuite()
        Node(suite, PeerAddress("alice", 1), 11, now).engine.resetSession(PeerAddress("bob", 2))
    }

    @Test
    fun aChangedIdentityNeedsExplicitAcceptanceAndThenWorks() = runTest {
        val suite = testCryptoSuite()
        val alice = Node(suite, PeerAddress("alice", 1), 11, now)
        val bob = Node(suite, PeerAddress("bob", 2), 22, now)
        handshake(alice, bob)

        // Боб преинсталира приложението: нова идентичност на същия адрес
        val reinstalledBob = Node(suite, PeerAddress("bob", 2), 23, now)
        val newBundle = reinstalledBob.bundle()
        assertFailsWith<ProtocolError.UntrustedIdentity> { alice.engine.establishSession(reinstalledBob.address, newBundle) }
        assertTrue(alice.engine.hasSession(bob.address)) // неуспешният опит не е пипнал старата сесия

        // потребителят потвърждава новата идентичност (напр. след сравняване на safety number)
        alice.engine.acceptIdentityChange("bob", reinstalledBob.identity.publicKeys, listOf(bob.address))
        assertFalse(alice.engine.hasSession(bob.address)) // старите сесии са нулирани
        assertEquals(reinstalledBob.identity.publicKeys, alice.identityStore.getRemoteIdentity("bob"))

        val established = alice.engine.establishSession(reinstalledBob.address, newBundle)
        assertEquals(TrustDecision.TRUSTED, established.trust)
        assertEquals("hi", txt(reinstalledBob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("hi")))))
        assertEquals("yo", txt(alice.engine.decrypt(bob.address, reinstalledBob.engine.encrypt(alice.address, msg("yo")))))
    }

    @Test
    fun acceptIdentityChangeValidatesItsArguments() = runTest {
        val suite = testCryptoSuite()
        val alice = Node(suite, PeerAddress("alice", 1), 11, now)
        val keys = IdentityKeyPair.generate(suite).publicKeys
        assertFailsWith<IllegalArgumentException> {
            alice.engine.acceptIdentityChange("bob", keys, listOf(PeerAddress("carol", 1)))
        }
        // собствената идентичност не може да се презапише
        assertFailsWith<IllegalArgumentException> { alice.engine.acceptIdentityChange("alice", keys, emptyList()) }
    }
}
