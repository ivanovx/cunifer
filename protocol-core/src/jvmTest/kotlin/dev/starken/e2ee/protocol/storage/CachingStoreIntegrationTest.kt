package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CachingStoreIntegrationTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
    private val keyId = ByteArray(32) { 1 }

    @Test
    fun persistentStateSurvivesReopeningFromTheBackend() = runTest {
        val backend = FakeBlobBackend()
        val first = PersistentState(CachingBlobStore.open(backend), protector) { 0L }
        first.skippedKeys.putBounded("s", keyId, 1, SecretBytes.adopt(ByteArray(32) { 5 }))

        // "рестарт": нов кеш, зареден от същия backend
        val second = PersistentState(CachingBlobStore.open(backend), protector) { 0L }
        assertTrue(second.skippedKeys.get("s", keyId, 1)!!.constantTimeEquals(SecretBytes.adopt(ByteArray(32) { 5 })))
    }

    @Test
    fun aBackendFailureLeavesTheStateUnchanged() = runTest {
        val backend = FakeBlobBackend()
        val state = PersistentState(CachingBlobStore.open(backend), protector) { 0L }
        backend.failNextCommit = true
        runCatching { state.skippedKeys.putBounded("s", keyId, 1, SecretBytes.adopt(ByteArray(32) { 5 })) }
        assertNull(state.skippedKeys.get("s", keyId, 1))
        state.skippedKeys.putBounded("s", keyId, 1, SecretBytes.adopt(ByteArray(32) { 5 }))
        assertNotNull(state.skippedKeys.get("s", keyId, 1))
    }
}
