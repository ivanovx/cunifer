package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.protocol.DeviceInfo
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyFactory
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.SkippedKeyPut
import dev.starken.e2ee.protocol.TrustDecision
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.awaitAll
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersistentStoresTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val blobs = InMemoryBlobStore()
    private val master = AeadAtRestProtector.generateMasterKey(suite)
    private val protector = AeadAtRestProtector(suite, master)
    private var clock = 0L

    private fun state(limits: ProtocolLimits = ProtocolLimits.DEFAULT, p: AtRestProtector = protector) =
        PersistentState(blobs, p, limits) { clock }

    private val keyId = ByteArray(32) { 1 }
    private fun mk(b: Int) = SecretBytes.adopt(ByteArray(32) { b.toByte() })

    @Test
    fun skippedKeysAreStoredEncryptedAndReadWithoutConsuming() = runTest {
        val cache = state().skippedKeys
        cache.putBounded("scope", keyId, 7, mk(0x77))
        assertTrue(cache.get("scope", keyId, 7)!!.constantTimeEquals(mk(0x77)))
        assertNotNull(cache.get("scope", keyId, 7)) // четенето не консумира
        assertTrue(cache.remove("scope", keyId, 7))
        assertFalse(cache.remove("scope", keyId, 7))

        cache.putBounded("scope", keyId, 8, mk(0x77))
        val raw = blobs.transaction { tx -> tx.scan("skipped", "").map { it.value } }
        assertEquals(1, raw.size)
        assertFalse(containsRun(raw.single(), 0x77, 16)) // ключът не е в чист вид
    }

    @Test
    fun skippedKeysSurviveARestart() = runTest {
        state().skippedKeys.putBounded("scope", keyId, 3, mk(5))
        val restarted = state() // нови обекти върху същата база и същия главен ключ
        assertTrue(restarted.skippedKeys.get("scope", keyId, 3)!!.constantTimeEquals(mk(5)))
    }

    @Test
    fun entriesExpireByWallClock() = runTest {
        val cache = state(ProtocolLimits(skippedKeyTtlMillis = 1_000)).skippedKeys
        cache.putBounded("s", keyId, 1, mk(1))
        clock = 999
        assertNotNull(cache.get("s", keyId, 1))
        clock = 1_001
        assertNull(cache.get("s", keyId, 1))
        assertEquals(0, blobs.transaction { tx -> tx.scan("skipped", "").size }) // изтритият е махнат от базата
    }

    @Test
    fun theOldestEntriesAreEvictedWhenFull() = runTest {
        val cache = state(ProtocolLimits(maxCachedSkippedKeys = 2)).skippedKeys
        cache.putBounded("s", keyId, 1, mk(1))
        cache.putBounded("s", keyId, 2, mk(2))
        cache.putBounded("s", keyId, 3, mk(3))
        assertNull(cache.get("s", keyId, 1))
        assertNotNull(cache.get("s", keyId, 2))
        assertNotNull(cache.get("s", keyId, 3))
    }

    @Test
    fun evictionAlsoAppliesInsideABatchCommit() = runTest {
        val s = state(ProtocolLimits(maxCachedSkippedKeys = 2))
        val puts = (1L..3L).map { SkippedKeyPut("s", keyId, it, mk(it.toInt())) }
        s.sessions.commit(PeerAddress("bob", 2), null, puts, emptyList())
        assertNull(s.skippedKeys.get("s", keyId, 1))
        assertNotNull(s.skippedKeys.get("s", keyId, 2))
        assertNotNull(s.skippedKeys.get("s", keyId, 3))
    }

    @Test
    fun scopesAreIsolatedAndClearable() = runTest {
        val cache = state().skippedKeys
        cache.putBounded("a", keyId, 1, mk(1))
        cache.putBounded("ab", keyId, 1, mk(2)) // префиксна близост не бива да смесва обхватите
        cache.clearScope("a")
        assertNull(cache.get("a", keyId, 1))
        assertNotNull(cache.get("ab", keyId, 1))
    }

    @Test
    fun aWrongMasterKeyIsAStorageError() = runTest {
        state().skippedKeys.putBounded("s", keyId, 1, mk(1))
        val wrong = state(p = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite)))
        assertFailsWith<ProtocolError.StorageError> { wrong.skippedKeys.get("s", keyId, 1) }
    }

    @Test
    fun preKeysSurviveARestartAndLoadedCopiesAreIndependent() = runTest {
        val factory = PreKeyFactory(suite)
        val identity = IdentityKeyPair.generate(suite)
        val spk = factory.generateSignedPreKey(identity, PeerAddress("bob", 2), 22, 5, 1_000)
        val otps = factory.generateOneTimePreKeys(10, 3)
        val first = state().preKeys
        first.storeSignedPreKey(spk)
        first.storeOneTimePreKeys(otps)

        val restarted = state().preKeys
        val loaded = restarted.loadSignedPreKey(5)!!
        assertEquals(1_000L, loaded.timestampMillis)
        assertTrue(loaded.keyPair.privateKey.constantTimeEquals(spk.keyPair.privateKey))
        loaded.close() // затварянето на копието не пипа записаното
        assertNotNull(restarted.loadSignedPreKey(5))
        assertNull(restarted.loadSignedPreKey(6))

        assertEquals(3, restarted.oneTimePreKeyCount())
        assertTrue(restarted.consumeOneTimePreKey(11))
        assertFalse(restarted.consumeOneTimePreKey(11))
        assertNull(restarted.loadOneTimePreKey(11))
        assertEquals(2, state().preKeys.oneTimePreKeyCount())
    }

    @Test
    fun theIdentityIsCreatedOnceAndRestoredAfterwards() = runTest {
        val address = PeerAddress("alice", 1)
        val first = PersistentIdentityKeyStore.open(blobs, protector, address, 11) { IdentityKeyPair.generate(suite) }
        val keys = first.getLocalIdentity().publicKeys

        // втори път: подадените новa идентичност и registrationId се игнорират
        val second = PersistentIdentityKeyStore.open(blobs, protector, address, 99) { IdentityKeyPair.generate(suite) }
        assertEquals(keys, second.getLocalIdentity().publicKeys)
        assertEquals(11, second.getRegistrationId())
        assertEquals(address, second.getLocalAddress())

        assertFailsWith<ProtocolError.StorageError> {
            PersistentIdentityKeyStore.open(blobs, protector, PeerAddress("alice", 2), 1) { IdentityKeyPair.generate(suite) }
        }
    }

    @Test
    fun trustDecisionsPersistPerUser() = runTest {
        val address = PeerAddress("alice", 1)
        val bob = IdentityKeyPair.generate(suite).publicKeys
        val store = PersistentIdentityKeyStore.open(blobs, protector, address, 11) { IdentityKeyPair.generate(suite) }
        assertEquals(TrustDecision.FIRST_USE, store.evaluateTrust("bob", bob))
        store.recordIdentity("bob", bob)

        val restarted = PersistentIdentityKeyStore.open(blobs, protector, address, 11) { IdentityKeyPair.generate(suite) }
        assertEquals(TrustDecision.TRUSTED, restarted.evaluateTrust("bob", bob))
        assertEquals(TrustDecision.UNTRUSTED_CHANGED_KEY, restarted.evaluateTrust("bob", IdentityKeyPair.generate(suite).publicKeys))
        assertEquals(bob, restarted.getRemoteIdentity("bob"))
        // собственият акаунт се сравнява с локалната идентичност и не може да се презапише
        assertEquals(TrustDecision.TRUSTED, restarted.evaluateTrust("alice", restarted.getLocalIdentity().publicKeys))
        assertFailsWith<IllegalArgumentException> { restarted.recordIdentity("alice", bob) }
    }

    @Test
    fun concurrentFirstTrustForDifferentDeviceIdentitiesHasOneWinner() = runTest {
        val address = PeerAddress("alice", 1)
        val store = PersistentIdentityKeyStore.open(blobs, protector, address, 11) {
            IdentityKeyPair.generate(suite)
        }
        val firstPair = IdentityKeyPair.generate(suite)
        val secondPair = IdentityKeyPair.generate(suite)
        val first = firstPair.publicKeys
        val second = secondPair.publicKeys
        val start = CompletableDeferred<Unit>()

        val results = listOf(first, second).map { candidate ->
            async(Dispatchers.Default) {
                start.await()
                runCatching { store.recordIdentityIfAccepted("bob", candidate, allowChangedIdentity = false) }
            }
        }
        start.complete(Unit)
        val completed = results.awaitAll()

        assertEquals(1, completed.count { it.getOrNull() == TrustDecision.FIRST_USE })
        assertEquals(1, completed.count { it.exceptionOrNull() is ProtocolError.UntrustedIdentity })
        val stored = assertNotNull(store.getRemoteIdentity("bob"))
        assertTrue(stored == first || stored == second)
        firstPair.close()
        secondPair.close()
        store.close()
    }

    @Test
    fun deviceListsPersist() = runTest {
        val devices = listOf(DeviceInfo(2, 22), DeviceInfo(3, 33))
        state().devices.setDevices("bob", devices)
        assertEquals(devices, state().devices.getDevices("bob"))
        assertNull(state().devices.getDevices("carol"))
    }
}
