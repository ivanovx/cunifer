package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.InboundPacket
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyFactory
import dev.starken.e2ee.protocol.ProtocolEngine
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.ProtocolDeliveryStatus
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.assertFalse
import kotlin.test.assertContentEquals

/** Устройство върху постоянен сторидж; [open] върху СЪЩАТА база и ключ е "рестарт" на приложението. */
class PersistentNode private constructor(
    val address: PeerAddress,
    val identityStore: PersistentIdentityKeyStore,
    val state: PersistentState,
    val engine: ProtocolEngine,
    private val suite: CryptoSuite,
) {
    suspend fun publishBundle(signedPreKeyId: Int = 1, oneTimePreKeyId: Int = 1): PreKeyBundle {
        val factory = PreKeyFactory(suite)
        val identity = identityStore.getLocalIdentity()
        val registrationId = identityStore.getRegistrationId()
        val spk = factory.generateSignedPreKey(identity, address, registrationId, signedPreKeyId, NOW)
        state.preKeys.storeSignedPreKey(spk)
        val otp = factory.generateOneTimePreKeys(oneTimePreKeyId, 1)
        state.preKeys.storeOneTimePreKeys(otp)
        return factory.buildBundle(address, registrationId, identity, spk, otp.single())
    }

    companion object {
        const val NOW = 1_800_000_000_000L

        suspend fun open(
            suite: CryptoSuite,
            address: PeerAddress,
            registrationId: Int,
            blobs: BlobStore,
            master: SecretBytes,
            limits: ProtocolLimits = ProtocolLimits.DEFAULT,
        ): PersistentNode {
            val protector = AeadAtRestProtector(suite, master)
            val identityStore = PersistentIdentityKeyStore.open(blobs, protector, address, registrationId) {
                IdentityKeyPair.generate(suite)
            }
            val state = PersistentState(blobs, protector, limits) { NOW }
            val engine = ProtocolEngine(
                suite, identityStore, state.preKeys, state.sessions, state.skippedKeys, { NOW }, limits = limits,
            )
            return PersistentNode(address, identityStore, state, engine, suite)
        }
    }
}

/** Симулира срив преди commit: ако транзакцията е пишела, докато е вдигнат флагът, тя се отхвърля (rollback). */
class CrashingBlobStore(private val delegate: BlobStore) : BlobStore {
    var crashOnWrite = false

    private class Tracking(private val tx: BlobTransaction) : BlobTransaction {
        var wrote = false

        override fun get(table: String, key: String) = tx.get(table, key)

        override fun put(table: String, key: String, value: ByteArray) {
            wrote = true
            tx.put(table, key, value)
        }

        override fun delete(table: String, key: String) {
            wrote = true
            tx.delete(table, key)
        }

        override fun scan(table: String, prefix: String) = tx.scan(table, prefix)
    }

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        delegate.transaction { tx ->
            val tracking = Tracking(tx)
            val result = block(tracking)
            if (crashOnWrite && tracking.wrote) throw IllegalStateException("simulated crash before commit")
            result
        }
}

class PersistenceEngineTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val aliceAddress = PeerAddress("alice", 1)
    private val bobAddress = PeerAddress("bob", 2)
    private val aliceBlobs = InMemoryBlobStore()
    private val bobBlobs = InMemoryBlobStore()
    private val aliceMaster = AeadAtRestProtector.generateMasterKey(suite)
    private val bobMaster = AeadAtRestProtector.generateMasterKey(suite)

    private suspend fun openAlice() = PersistentNode.open(suite, aliceAddress, 11, aliceBlobs, aliceMaster)

    private suspend fun openBob(blobs: BlobStore = bobBlobs) = PersistentNode.open(suite, bobAddress, 22, blobs, bobMaster)

    private fun msg(s: String) = s.encodeToByteArray()
    private fun txt(b: ByteArray) = b.decodeToString()

    private suspend fun handshake(alice: PersistentNode, bob: PersistentNode) {
        alice.engine.establishSession(bob.address, bob.publishBundle())
        assertEquals("first", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("first")))))
        assertEquals("reply", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("reply")))))
    }

    @Test
    fun theConversationSurvivesRestartsOfBothSides() = runTest {
        var alice = openAlice()
        var bob = openBob()
        val aliceKeys = alice.identityStore.getLocalIdentity().publicKeys
        handshake(alice, bob)

        repeat(3) { round ->
            // рестарт на двете страни: нови обекти върху същата база и същия главен ключ
            alice = openAlice()
            bob = openBob()
            assertEquals(aliceKeys, alice.identityStore.getLocalIdentity().publicKeys) // идентичността е възстановена
            assertEquals("a$round", txt(bob.engine.decrypt(alice.address, alice.engine.encrypt(bob.address, msg("a$round")))))
            assertEquals("b$round", txt(alice.engine.decrypt(bob.address, bob.engine.encrypt(alice.address, msg("b$round")))))
        }

        assertEquals(22, alice.state.sessions.sessionRegistrationId(bobAddress)) // индексът за fan-out
    }

    @Test
    fun acceptingFirstPreKeyMessageRollsBackAllStateOnStorageFailure() = runTest {
        val alice = openAlice()
        val bobStorage = CrashingBlobStore(bobBlobs)
        val bob = openBob(bobStorage)
        val bundle = bob.publishBundle()
        alice.engine.establishSession(bob.address, bundle)
        val firstMessage = alice.engine.encrypt(bob.address, msg("retry after storage failure"))

        bobStorage.crashOnWrite = true
        assertFailsWith<IllegalStateException> { bob.engine.decrypt(alice.address, firstMessage) }
        assertFalse(bob.engine.hasSession(alice.address))
        val unconsumed = assertNotNull(bob.state.preKeys.loadOneTimePreKey(1))
        unconsumed.close()
        assertNull(bob.identityStore.getRemoteIdentity(aliceAddress.userId))

        bobStorage.crashOnWrite = false
        assertEquals("retry after storage failure", txt(bob.engine.decrypt(alice.address, firstMessage)))
        assertTrue(bob.engine.hasSession(alice.address))
        assertNull(bob.state.preKeys.loadOneTimePreKey(1))
        assertEquals(alice.identityStore.getLocalIdentity().publicKeys, bob.identityStore.getRemoteIdentity(aliceAddress.userId))
    }

    @Test
    fun persistentStoresOnDifferentBlobStoresAreRejectedBeforeFirstCommit() = runTest {
        val alice = openAlice()
        val protector = AeadAtRestProtector(suite, bobMaster)
        val remoteIdentity = PersistentIdentityKeyStore.open(
            InMemoryBlobStore(),
            protector,
            bobAddress,
            22,
        ) { IdentityKeyPair.generate(suite) }
        val state = PersistentState(bobBlobs, protector) { PersistentNode.NOW }
        val factory = PreKeyFactory(suite)
        val identity = remoteIdentity.getLocalIdentity()
        val signed = factory.generateSignedPreKey(identity, bobAddress, 22, 1, PersistentNode.NOW)
        val oneTime = factory.generateOneTimePreKeys(1, 1)
        state.preKeys.storeSignedPreKey(signed)
        state.preKeys.storeOneTimePreKeys(oneTime)
        val bundle = try {
            factory.buildBundle(bobAddress, 22, identity, signed, oneTime.single())
        } finally {
            signed.close()
            oneTime.forEach { it.close() }
        }
        val bobEngine = ProtocolEngine(
            suite,
            remoteIdentity,
            state.preKeys,
            state.sessions,
            state.skippedKeys,
            { PersistentNode.NOW },
        )

        alice.engine.establishSession(bobAddress, bundle)
        val packet = alice.engine.encrypt(bobAddress, msg("must not partially commit"))
        assertFailsWith<ProtocolError.AtomicStorageRequired> { bobEngine.decrypt(aliceAddress, packet) }
        assertFalse(bobEngine.hasSession(aliceAddress))
        val unconsumed = assertNotNull(state.preKeys.loadOneTimePreKey(1))
        unconsumed.close()
        assertNull(remoteIdentity.getRemoteIdentity(aliceAddress.userId))
    }

    @Test
    fun skippedKeysSurviveARestartAndStillWorkOnce() = runTest {
        val alice = openAlice()
        var bob = openBob()
        handshake(alice, bob)
        val m = (0 until 4).map { alice.engine.encrypt(bobAddress, msg("m$it")) }

        assertEquals("m3", txt(bob.engine.decrypt(aliceAddress, m[3]))) // m0..m2 са пропуснати и записани
        bob = openBob() // рестарт
        for (i in listOf(1, 0, 2)) assertEquals("m$i", txt(bob.engine.decrypt(aliceAddress, m[i])))
        assertFailsWith<ProtocolError.ReplayDetected> { bob.engine.decrypt(aliceAddress, m[1]) }
    }

    @Test
    fun aCrashBeforeCommitRollsBackSessionAndSkippedKeysTogether() = runTest {
        val crashing = CrashingBlobStore(bobBlobs)
        val alice = openAlice()
        val bob = openBob(crashing)
        handshake(alice, bob)
        val m = (0 until 4).map { alice.engine.encrypt(bobAddress, msg("m$it")) }
        val sessionId = bob.state.sessions.load(aliceAddress)!!.use { it.current.sessionId }
        val ratchetKeyId = (InboundPacket.decode(m[3]) as InboundPacket.Message).packet.ratchetKey.copyBytes()

        crashing.crashOnWrite = true
        assertFailsWith<IllegalStateException> { bob.engine.decrypt(aliceAddress, m[3]) }
        crashing.crashOnWrite = false

        // нито сесията е напреднала, нито пропуснатите ключове са записани
        assertNull(bob.state.skippedKeys.get(sessionId, ratchetKeyId, 0))
        assertEquals("m3", txt(bob.engine.decrypt(aliceAddress, m[3]))) // същото съобщение минава при повторен опит
        assertNotNull(bob.state.skippedKeys.get(sessionId, ratchetKeyId, 0))
        assertEquals("m0", txt(bob.engine.decrypt(aliceAddress, m[0])))
    }

    @Test
    fun aCrashWhileEncryptingNeverReusesAKey() = runTest {
        val crashing = CrashingBlobStore(aliceBlobs)
        val alice = PersistentNode.open(suite, aliceAddress, 11, crashing, aliceMaster)
        val bob = openBob()
        handshake(alice, bob)

        crashing.crashOnWrite = true
        assertFailsWith<IllegalStateException> { alice.engine.encrypt(bobAddress, msg("lost")) }
        crashing.crashOnWrite = false

        // състоянието не е напреднало: следващото съобщение се шифрова с ТОЗИ ЖЕ ключ, но предишното не е излязло никъде
        assertEquals("sent", txt(bob.engine.decrypt(aliceAddress, alice.engine.encrypt(bobAddress, msg("sent")))))
    }

    @Test
    fun durableInboxAndOutboxRetriesDoNotAdvanceRatchetsTwice() = runTest {
        var alice = openAlice()
        var bob = openBob()
        handshake(alice, bob)

        val body = msg("durable delivery")
        val appContext = msg("conversation:7")
        val packet = alice.engine.encryptForOutbox(bobAddress, "out-1", body, appContext)
        assertContentEquals(packet, alice.engine.encryptForOutbox(bobAddress, "out-1", body, appContext))
        assertFailsWith<ProtocolError.DeliveryIdConflict> {
            alice.engine.encryptForOutbox(bobAddress, "out-1", msg("different body"), appContext)
        }
        assertFailsWith<ProtocolError.DeliveryIdConflict> {
            alice.engine.encryptForOutbox(bobAddress, "out-1", body, msg("different context"))
        }

        alice = openAlice()
        assertContentEquals(packet, alice.engine.encryptForOutbox(bobAddress, "out-1", body, appContext))
        assertContentEquals(body, bob.engine.decryptToInbox(aliceAddress, "in-1", packet, appContext))
        assertContentEquals(body, bob.engine.decryptToInbox(aliceAddress, "in-1", packet, appContext))
        assertFailsWith<ProtocolError.DeliveryIdConflict> {
            bob.engine.decryptToInbox(aliceAddress, "in-1", packet, msg("different context"))
        }

        bob = openBob()
        assertContentEquals(body, bob.engine.decryptToInbox(aliceAddress, "in-1", packet, appContext))
        bob.engine.acknowledgeIncoming(aliceAddress, "in-1")
        val received = assertNotNull(bob.state.sessions.loadIncoming(aliceAddress, "in-1"))
        assertEquals(ProtocolDeliveryStatus.ACKNOWLEDGED, received.status)
        assertNull(received.payload)
        assertFailsWith<ProtocolError.DeliveryAlreadyAcknowledged> {
            bob.engine.decryptToInbox(aliceAddress, "in-1", packet, appContext)
        }
        bob.engine.forgetAcknowledgedIncoming(aliceAddress, "in-1")
        assertNull(bob.state.sessions.loadIncoming(aliceAddress, "in-1"))

        alice.engine.acknowledgeOutgoing(bobAddress, "out-1")
        val sent = assertNotNull(alice.state.sessions.loadOutgoing(bobAddress, "out-1"))
        assertEquals(ProtocolDeliveryStatus.ACKNOWLEDGED, sent.status)
        assertNull(sent.payload)
        assertFailsWith<ProtocolError.DeliveryAlreadyAcknowledged> {
            alice.engine.encryptForOutbox(bobAddress, "out-1", body, appContext)
        }
        alice.engine.forgetAcknowledgedOutgoing(bobAddress, "out-1")
        assertNull(alice.state.sessions.loadOutgoing(bobAddress, "out-1"))
    }

    @Test
    fun outboxFailureRollsBackRatchetStateAndPayloadTogether() = runTest {
        val aliceStorage = CrashingBlobStore(aliceBlobs)
        val alice = PersistentNode.open(suite, aliceAddress, 11, aliceStorage, aliceMaster)
        val bob = openBob()
        handshake(alice, bob)

        aliceStorage.crashOnWrite = true
        assertFailsWith<IllegalStateException> {
            alice.engine.encryptForOutbox(bobAddress, "out-crash", msg("retry"))
        }
        assertNull(alice.engine.loadOutgoing(bobAddress, "out-crash"))

        aliceStorage.crashOnWrite = false
        val packet = alice.engine.encryptForOutbox(bobAddress, "out-crash", msg("retry"))
        assertEquals("retry", txt(bob.engine.decrypt(aliceAddress, packet)))
    }

    @Test
    fun initialPreKeyInboxDeliveryRollsBackPayloadAndPreKeyTogether() = runTest {
        val alice = openAlice()
        val bobStorage = CrashingBlobStore(bobBlobs)
        val bob = openBob(bobStorage)
        alice.engine.establishSession(bob.address, bob.publishBundle())
        val packet = alice.engine.encryptForOutbox(bob.address, "initial-out", msg("initial payload"))

        bobStorage.crashOnWrite = true
        assertFailsWith<IllegalStateException> {
            bob.engine.decryptToInbox(alice.address, "initial-in", packet)
        }
        assertFalse(bob.engine.hasSession(alice.address))
        assertNull(bob.state.sessions.loadIncoming(alice.address, "initial-in"))
        val available = assertNotNull(bob.state.preKeys.loadOneTimePreKey(1))
        available.close()
        assertNull(bob.identityStore.getRemoteIdentity(aliceAddress.userId))

        bobStorage.crashOnWrite = false
        assertEquals("initial payload", txt(bob.engine.decryptToInbox(alice.address, "initial-in", packet)))
        assertNull(bob.state.preKeys.loadOneTimePreKey(1))
        val delivery = assertNotNull(bob.state.sessions.loadIncoming(alice.address, "initial-in"))
        assertEquals(ProtocolDeliveryStatus.PENDING, delivery.status)
        assertEquals("initial payload", txt(assertNotNull(delivery.payload)))
    }

    @Test
    fun aWrongMasterKeyIsAStorageErrorNotCorruption() = runTest {
        val alice = openAlice()
        val bob = openBob()
        handshake(alice, bob)
        val wrong = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))

        assertFailsWith<ProtocolError.StorageError> {
            PersistentState(bobBlobs, wrong) { PersistentNode.NOW }.sessions.load(aliceAddress)
        }
        assertFailsWith<ProtocolError.StorageError> {
            PersistentIdentityKeyStore.open(bobBlobs, wrong, bobAddress, 22) { IdentityKeyPair.generate(suite) }
        }
        // правилният ключ още работи
        assertNotNull(openBob().state.sessions.load(aliceAddress))
    }

    @Test
    fun removingASessionAlsoClearsItsSkippedKeys() = runTest {
        val alice = openAlice()
        val bob = openBob()
        handshake(alice, bob)
        val m = (0 until 3).map { alice.engine.encrypt(bobAddress, msg("m$it")) }
        bob.engine.decrypt(aliceAddress, m[2]) // m0, m1 са в кеша
        val sessionId = bob.state.sessions.load(aliceAddress)!!.use { it.current.sessionId }
        val ratchetKeyId = (InboundPacket.decode(m[2]) as InboundPacket.Message).packet.ratchetKey.copyBytes()
        assertNotNull(bob.state.skippedKeys.get(sessionId, ratchetKeyId, 0))

        bob.state.sessions.remove(aliceAddress)
        assertNull(bob.state.sessions.load(aliceAddress))
        assertNull(bob.state.sessions.sessionRegistrationId(aliceAddress))
        assertNull(bob.state.skippedKeys.get(sessionId, ratchetKeyId, 0))
    }
}
