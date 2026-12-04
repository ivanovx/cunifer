package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RatchetChainTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val kdf = RatchetKdf(suite.kdf)

    private fun key(b: Int) = SecretBytes.adopt(ByteArray(32) { b.toByte() })

    @Test
    fun senderAndReceiverDeriveIdenticalKeysAndAdvanceIsNotCommitted() {
        val sender = RatchetChain(key(7))
        val receiver = RatchetChain(key(7))
        val sent = (0 until 5).map { sender.step(kdf) }

        val adv = receiver.advanceTo(4, 10, kdf)
        assertEquals(4, adv.skipped.size)
        assertEquals(4L, adv.message.number)
        assertTrue(adv.message.seed.constantTimeEquals(sent[4].seed))
        adv.skipped.forEachIndexed { i, m ->
            assertEquals(i.toLong(), m.number)
            assertTrue(m.seed.constantTimeEquals(sent[i].seed))
        }
        assertEquals(0L, receiver.counter, "original chain must stay untouched until commit")
        assertEquals(5L, adv.chainAfter.counter)
    }

    @Test
    fun windowIsEnforcedAtTheBoundary() {
        val chain = RatchetChain(key(1))
        chain.advanceTo(10, 10, kdf).close()
        val e = assertFailsWith<ProtocolError.SkippedWindowExceeded> { chain.advanceTo(11, 10, kdf) }
        assertEquals(11L, e.requested)
    }

    @Test
    fun oldCountersAreReplays() {
        val chain = RatchetChain(key(1))
        repeat(3) { chain.step(kdf) }
        assertFailsWith<ProtocolError.ReplayDetected> { chain.advanceTo(2, 10, kdf) }
        assertFailsWith<ProtocolError.MalformedPacket> { chain.advanceTo(-1, 10, kdf) }
    }

    @Test
    fun endToEndAeadWithDerivedMessageKeys() {
        val sender = RatchetChain(key(5))
        val receiver = RatchetChain(key(5))
        val msg = sender.step(kdf)
        val aad = "hdr".encodeToByteArray()

        val enc = kdf.expandMessageKey(msg.seed)
        val ct = suite.aead.encrypt(enc.aeadKey, enc.nonce, "hello".encodeToByteArray(), aad)

        val adv = receiver.advanceTo(msg.number, 10, kdf)
        val dec = kdf.expandMessageKey(adv.message.seed)
        assertEquals("hello", suite.aead.decrypt(dec.aeadKey, dec.nonce, ct, aad).decodeToString())
    }

    @Test
    fun rootStepIsDomainSeparatedAndDeterministic() {
        val dh = key(3)
        val a = kdf.rootStep(key(9), dh)
        val b = kdf.rootStep(key(9), dh)
        assertTrue(a.rootKey.constantTimeEquals(b.rootKey))
        assertTrue(a.chainKey.constantTimeEquals(b.chainKey))
        assertTrue(!a.rootKey.constantTimeEquals(a.chainKey))
    }
}
