package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Едно устройство със собствени стореве и engine. */
class Party(
    suite: CryptoSuite,
    val address: PeerAddress,
    private val registrationId: Int,
    now: Long,
    limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    val identity: IdentityKeyPair = IdentityKeyPair.generate(suite),
) {
    val identityStore = InMemoryIdentityKeyStore(address, identity, registrationId)
    val preKeyStore = InMemoryPreKeyStore()
    val sessionStore = InMemorySessionStore()
    val engine = ProtocolEngine(
        suite, identityStore, preKeyStore, sessionStore, InMemorySkippedKeyCache(limits), { now }, limits = limits,
    )
    private val clock = now
    private val factory = PreKeyFactory(suite)
    private var nextSignedPreKey = 1
    private var nextOneTimePreKey = 1

    suspend fun publishBundle(withOtp: Boolean = true, storeSignedPreKey: Boolean = true): PreKeyBundle {
        val spk = factory.generateSignedPreKey(identity, address, registrationId, nextSignedPreKey++, clock)
        if (storeSignedPreKey) preKeyStore.storeSignedPreKey(spk)
        val otp = if (withOtp) {
            factory.generateOneTimePreKeys(nextOneTimePreKey++, 1).single().also { preKeyStore.storeOneTimePreKeys(listOf(it)) }
        } else {
            null
        }
        return factory.buildBundle(address, registrationId, identity, spk, otp)
    }

}

class ProtocolEngineTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val now = 1_800_000_000_000L

    private fun party(user: String, device: Int, reg: Int, limits: ProtocolLimits = ProtocolLimits.DEFAULT, identity: IdentityKeyPair? = null) =
        Party(suite, PeerAddress(user, device), reg, now, limits, identity ?: IdentityKeyPair.generate(suite))

    private fun msg(s: String) = s.encodeToByteArray()
    private fun txt(b: ByteArray) = b.decodeToString()
    private fun typeOf(packet: ByteArray) = packet[2].toInt()
    private fun flipLast(b: ByteArray) = b.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }

    /** Алиса -> Боб (PreKeyMessage), Боб -> Алиса (отговор): след това и двете страни са в нормален ratchet. */
    private suspend fun handshake(alice: Party, bob: Party) {
        alice.engine.establishSession(bob.address, bob.publishBundle())
        assertEquals("first", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("first")))))
        assertEquals("reply", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("reply")))))
    }

    @Test
    fun conversationFromBundleThroughTheRatchet() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        val established = alice.engine.establishSession(bob.address, bob.publishBundle())
        assertEquals(TrustDecision.FIRST_USE, established.trust)
        assertTrue(alice.engine.hasSession(bob.address))
        assertFalse(bob.engine.hasSession(alice.address))

        val first = alice.engine.encrypt(bob.address, msg("hi bob"))
        assertEquals(2, typeOf(first)) // PREKEY_MESSAGE
        assertEquals("hi bob", txt(bob.engine.decrypt(alice.address, first)))
        assertEquals(0, bob.preKeyStore.oneTimePreKeyCount()) // консумиран след успех
        assertEquals(alice.identity.publicKeys, bob.identityStore.getRemoteIdentity("alice"))
        assertEquals(bob.identity.publicKeys, alice.identityStore.getRemoteIdentity("bob"))

        val reply = bob.engine.encrypt(alice.address, msg("hi alice"))
        assertEquals(1, typeOf(reply))
        assertEquals("hi alice", txt(alice.engine.decrypt(bob.address, reply)))
        assertEquals(1, typeOf(alice.engine.encrypt(bob.address, msg("x")))) // вече не е PreKey

        repeat(5) { i ->
            assertEquals("a$i", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("a$i")))))
            assertEquals("b$i", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b$i")))))
        }

    }

    @Test
    fun noSessionMeansSessionNotFound() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        assertFailsWith<ProtocolError.SessionNotFound> { alice.engine.encrypt(bob.address, msg("x")) }
        handshake(alice, bob)
        val m = alice.engine.encrypt(bob.address, msg("x"))
        assertFailsWith<ProtocolError.SessionNotFound> { bob.engine.decrypt(PeerAddress("carol", 1), m) }
    }

    @Test
    fun initiatorMayStreamSeveralPreKeyMessagesBeforeAReply() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        val packets = (1..3).map { alice.engine.encrypt(bob.address, msg("m$it")) }
        packets.forEach { assertEquals(2, typeOf(it)) }
        packets.forEachIndexed { i, p -> assertEquals("m${i + 1}", txt(bob.engine.decrypt(alice.address, p))) }
        assertFailsWith<ProtocolError.ReplayDetected> { bob.engine.decrypt(alice.address, packets[0]) } // повторна доставка
    }

    @Test
    fun outOfOrderAndLostMessages() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        handshake(alice, bob)
        val m = (0 until 5).map { alice.engine.encrypt(bob.address, msg("m$it")) }

        for (i in listOf(2, 0, 4, 1, 3)) assertEquals("m$i", txt(bob.engine.decrypt(alice.address, m[i])))
        assertFailsWith<ProtocolError.ReplayDetected> { bob.engine.decrypt(alice.address, m[2]) }
        assertFailsWith<ProtocolError.ReplayDetected> { bob.engine.decrypt(alice.address, m[0]) }
    }

    @Test
    fun lateMessagesOfAnOldChainSurviveTheDhRatchet() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        val a = (1..3).map { alice.engine.encrypt(bob.address, msg("a$it")) }

        assertEquals("a1", txt(bob.engine.decrypt(alice.address, a[0])))
        assertEquals("b1", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b1")))))
        val a4 = alice.engine.encrypt(bob.address, msg("a4")) // нова верига, PN = 3
        assertEquals("a4", txt(bob.engine.decrypt(alice.address, a4))) // a2, a3 се пазят от старата верига
        assertEquals("a2", txt(bob.engine.decrypt(alice.address, a[1])))
        assertEquals("a3", txt(bob.engine.decrypt(alice.address, a[2])))
    }

    @Test
    fun aTamperedFirstMessageChangesNothing() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        val first = alice.engine.encrypt(bob.address, msg("hi"))

        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { bob.engine.decrypt(alice.address, flipLast(first)) }
        assertEquals(1, bob.preKeyStore.oneTimePreKeyCount()) // one-time prekey не е консумиран
        assertFalse(bob.engine.hasSession(alice.address))
        assertNull(bob.identityStore.getRemoteIdentity("alice"))

        assertEquals("hi", txt(bob.engine.decrypt(alice.address, first))) // истинският пакет още минава
    }

    @Test
    fun aTamperedMessageDoesNotAdvanceTheSession() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        handshake(alice, bob)
        val m = alice.engine.encrypt(bob.address, msg("real"))
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { bob.engine.decrypt(alice.address, flipLast(m)) }
        assertEquals("real", txt(bob.engine.decrypt(alice.address, m)))
    }

    @Test
    fun aForgedPacketCannotBurnASkippedKey() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        handshake(alice, bob)
        val m1 = alice.engine.encrypt(bob.address, msg("m1"))
        val m2 = alice.engine.encrypt(bob.address, msg("m2"))
        assertEquals("m2", txt(bob.engine.decrypt(alice.address, m2))) // m1 е пропуснато и е в кеша

        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { bob.engine.decrypt(alice.address, flipLast(m1)) }
        assertEquals("m1", txt(bob.engine.decrypt(alice.address, m1))) // ключът е оцелял
    }

    @Test
    fun skippedWindowIsEnforcedAndLeavesStateIntact() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22, ProtocolLimits(maxSkippedMessagesPerChain = 3))
        handshake(alice, bob)
        val m = (0 until 6).map { alice.engine.encrypt(bob.address, msg("m$it")) }
        assertFailsWith<ProtocolError.SkippedWindowExceeded> { bob.engine.decrypt(alice.address, m[5]) }
        assertEquals("m0", txt(bob.engine.decrypt(alice.address, m[0])))
        assertEquals("m3", txt(bob.engine.decrypt(alice.address, m[3]))) // gap = 2, в границата
    }

    @Test
    fun handshakeRejections() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        val first = alice.engine.encrypt(bob.address, msg("hi"))
        val original = (InboundPacket.decode(first) as InboundPacket.PreKey).message

        // подправен подпис на инициатора
        val badSignature = original.signature.also { it[0] = (it[0].toInt() xor 1).toByte() }
        val forged = PreKeyMessage(
            original.version, original.suiteId, original.sender, original.registrationId, original.identitySigningKey,
            original.identityDhKey, original.ephemeralKey, original.signedPreKeyId, original.oneTimePreKeyId, badSignature, original.inner,
        ).encode()
        assertFailsWith<ProtocolError.InvalidSignature> { bob.engine.decrypt(alice.address, forged) }

        // подателят от транспорта не съвпада с вградения
        assertFailsWith<ProtocolError.HandshakeFailed> { bob.engine.decrypt(PeerAddress("alice", 9), first) }

        // съобщение, адресирано до друго устройство на Боб (подписът е вързан към получателя)
        val bob3 = party("bob", 3, 33, identity = bob.identity)
        assertFailsWith<ProtocolError.InvalidSignature> { bob3.engine.decrypt(alice.address, first) }

        // сменена идентичност на Алиса спрямо запазената
        bob.identityStore.recordIdentity("alice", IdentityKeyPair.generate(suite).publicKeys)
        assertFailsWith<ProtocolError.UntrustedIdentity> { bob.engine.decrypt(alice.address, first) }

        assertEquals(1, bob.preKeyStore.oneTimePreKeyCount()) // нищо от горното не е консумирало prekey
        assertFalse(bob.engine.hasSession(alice.address))
    }

    @Test
    fun aRotatedSignedPreKeyIsReportedAndNoSessionIsCreated() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle(storeSignedPreKey = false))
        val first = alice.engine.encrypt(bob.address, msg("hi"))
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { bob.engine.decrypt(alice.address, first) }
        assertFalse(bob.engine.hasSession(alice.address))
    }

    @Test
    fun bundleWithoutOneTimePreKeyWorks() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle(withOtp = false))
        assertEquals("hi", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("hi")))))
        assertEquals("yo", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("yo")))))
    }

    @Test
    fun simultaneousInitiationConverges() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        bob.engine.establishSession(alice.address, alice.publishBundle())
        val fromAlice = alice.engine.encrypt(bob.address, msg("from alice"))
        val fromBob = bob.engine.encrypt(alice.address, msg("from bob"))

        assertEquals("from alice", txt(bob.engine.decrypt(alice.address, fromAlice)))
        assertEquals("from bob", txt(alice.engine.decrypt(bob.address, fromBob)))

        repeat(3) { i ->
            assertEquals("a$i", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("a$i")))))
            assertEquals("b$i", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b$i")))))
        }
    }

    @Test
    fun reestablishingArchivesTheOldSessionSoLateMessagesStillDecrypt() = runTest {
        val alice = party("alice", 1, 11)
        val bob = party("bob", 2, 22)
        handshake(alice, bob)
        val late = alice.engine.encrypt(bob.address, msg("late")) // още не е доставено

        // Алиса започва нова сесия с нов bundle на Боб
        alice.engine.establishSession(bob.address, bob.publishBundle())
        assertEquals("fresh", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("fresh")))))
        assertEquals("late", txt(bob.engine.decrypt(alice.address, late))) // от архивираната сесия
    }

    @Test
    fun fanOutToAllDevicesOfBobAndToMyOtherDevice() = runTest {
        val alice1 = party("alice", 1, 11)
        val alice4 = party("alice", 4, 14, identity = alice1.identity)
        val bob2 = party("bob", 2, 22)
        val bob3 = party("bob", 3, 33, identity = bob2.identity)

        val directory = InMemoryDeviceDirectory()
        directory.setDevices("bob", listOf(DeviceInfo(2, 22), DeviceInfo(3, 33)))
        directory.setDevices("alice", listOf(DeviceInfo(1, 11), DeviceInfo(4, 14)))
        val planner = FanOutPlanner(alice1.identityStore, directory, alice1.sessionStore)

        val plan = planner.plan("bob")
        assertEquals(setOf(bob2.address, bob3.address, alice4.address), plan.addresses.toSet())
        assertEquals(3, plan.needingSession.size)

        val bundles = mapOf(
            bob2.address to bob2.publishBundle(),
            bob3.address to bob3.publishBundle(),
            alice4.address to alice4.publishBundle(),
        )
        plan.needingSession.forEach { alice1.engine.establishSession(it.address, bundles.getValue(it.address)) }
        // второто устройство на Боб споделя идентичността => доверено без нов TOFU
        assertEquals(TrustDecision.TRUSTED, alice1.identityStore.evaluateTrust("bob", bob3.identity.publicKeys))

        val ready = planner.plan("bob")
        assertEquals(3, ready.ready.size)
        val result = FanOutExecutor().execute(ready.addresses) { alice1.engine.encrypt(it, msg("hello all")) }
        assertTrue(result.isComplete)

        for (device in listOf(bob2, bob3, alice4)) {
            val packet = result.successes.getValue(device.address)
            assertEquals("hello all", txt(device.engine.decrypt(alice1.address, packet)))
        }
        assertNotNull(alice4.sessionStore.load(alice1.address))
    }
}
