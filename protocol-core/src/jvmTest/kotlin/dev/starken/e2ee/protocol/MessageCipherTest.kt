package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class MessageCipherTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val kdf = RatchetKdf(suite.kdf)
    private val cipher = MessageCipher(suite, kdf)

    private val alice = PeerAddress("alice", 1)
    private val bob = PeerAddress("bob", 2)
    private val ikA = suite.keyAgreement.generateKeyPair().publicKey
    private val ikB = suite.keyAgreement.generateKeyPair().publicKey
    private val ratchetKey = suite.keyAgreement.generateKeyPair().publicKey
    private val ctx = PairwiseContext(alice, bob, ikA, ikB)

    private fun chain() = RatchetChain(SecretBytes.adopt(ByteArray(32) { 5 }))

    private fun seedFor(counter: Long): SecretBytes = chain().advanceTo(counter, 100, kdf).message.seed

    @Test
    fun roundTripThroughTheWire() {
        val sender = chain()
        val receiver = chain()
        val wire = cipher.seal(sender.step(kdf), ratchetKey, 0, "hello".encodeToByteArray(), ctx).encode()

        val packet = WirePacket.decode(wire)
        val adv = receiver.advanceTo(packet.counter, 10, kdf)
        assertEquals("hello", cipher.open(adv.message.seed, packet, ctx).decodeToString())
    }

    @Test
    fun tamperedHeaderFailsAuthentication() {
        val p = cipher.seal(chain().step(kdf), ratchetKey, 0, "x".encodeToByteArray(), ctx)
        val forgedCounter = WirePacket(1, p.suiteId, p.packetType, p.ratchetKey, p.previousCounter, p.counter + 1, p.ciphertext)
        val forgedPn = WirePacket(1, p.suiteId, p.packetType, p.ratchetKey, p.previousCounter + 1, p.counter, p.ciphertext)
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), forgedCounter, ctx) }
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), forgedPn, ctx) }
    }

    @Test
    fun wrongContextFailsAuthentication() {
        val p = cipher.seal(chain().step(kdf), ratchetKey, 0, "x".encodeToByteArray(), ctx, "app".encodeToByteArray())
        val reflected = PairwiseContext(bob, alice, ikB, ikA)
        val otherIdentity = PairwiseContext(alice, bob, ikB, ikB)
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), p, reflected, "app".encodeToByteArray()) }
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), p, otherIdentity, "app".encodeToByteArray()) }
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), p, ctx, "other".encodeToByteArray()) }
        assertEquals("x", cipher.open(seedFor(0), p, ctx, "app".encodeToByteArray()).decodeToString())
    }

    @Test
    fun flippedCiphertextFailsAuthentication() {
        val p = cipher.seal(chain().step(kdf), ratchetKey, 0, "secret".encodeToByteArray(), ctx)
        val ct = p.ciphertext.also { it[0] = (it[0].toInt() xor 1).toByte() }
        val forged = WirePacket(1, p.suiteId, p.packetType, p.ratchetKey, p.previousCounter, p.counter, ct)
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { cipher.open(seedFor(0), forged, ctx) }
    }

    @Test
    fun foreignSuiteIsRejectedAsMalformed() {
        val p = cipher.seal(chain().step(kdf), ratchetKey, 0, "x".encodeToByteArray(), ctx)
        val foreign = WirePacket(1, 2, p.packetType, p.ratchetKey, p.previousCounter, p.counter, p.ciphertext)
        assertFailsWith<ProtocolError.MalformedPacket> { cipher.open(seedFor(0), foreign, ctx) }
    }

    @Test
    fun outOfOrderDeliveryViaSkippedKeyCache() = runTest {
        val sender = chain()
        var receiver = chain()
        val cache = InMemorySkippedKeyCache(ProtocolLimits.DEFAULT)
        val keyId = ratchetKey.copyBytes()
        val packets = (0 until 3).map { cipher.seal(sender.step(kdf), ratchetKey, 0, "m$it".encodeToByteArray(), ctx) }

        // пристига първо №2: №0 и №1 се пропускат
        val adv = receiver.advanceTo(packets[2].counter, 10, kdf)
        assertEquals("m2", cipher.open(adv.message.seed, packets[2], ctx).decodeToString())
        // commit едва след успешна автентикация
        receiver = adv.chainAfter
        adv.skipped.forEach { cache.putBounded("s", keyId, it.number, it.seed) }

        // закъснялото №0 идва от кеша; ключът се изтрива едва след успех
        val seed0 = assertNotNull(cache.get("s", keyId, 0))
        assertEquals("m0", cipher.open(seed0, packets[0], ctx).decodeToString())
        cache.remove("s", keyId, 0)

        // повторение на №0: няма ключ => replay
        assertNull(cache.get("s", keyId, 0))
        assertFailsWith<ProtocolError.ReplayDetected> { receiver.advanceTo(0, 10, kdf) }
        // №1 още е достъпен
        assertNotNull(cache.get("s", keyId, 1))
    }
}
