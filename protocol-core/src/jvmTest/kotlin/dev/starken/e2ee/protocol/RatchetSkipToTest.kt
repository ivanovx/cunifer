package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class RatchetSkipToTest {
    private val kdf = RatchetKdf(JvmCryptoSuite.create(AeadKind.AES_256_GCM).kdf)
    private fun chain() = RatchetChain(SecretBytes.adopt(ByteArray(32) { 3 }))

    @Test
    fun skipToDerivesKeysBelowTheTargetOnACopy() {
        val sender = chain()
        val sent = (0 until 4).map { sender.step(kdf) }
        val receiver = chain()
        val skip = receiver.skipTo(3, 10, kdf)
        assertEquals(listOf(0L, 1L, 2L), skip.skipped.map { it.number })
        skip.skipped.forEachIndexed { i, m -> assertTrue(m.seed.constantTimeEquals(sent[i].seed)) }
        assertEquals(3L, skip.chainAfter.counter)
        assertEquals(0L, receiver.counter) // оригиналът не е пипнат
    }

    @Test
    fun targetAtOrBelowCounterSkipsNothingAndWindowIsEnforced() {
        val c = chain()
        repeat(2) { c.step(kdf) }
        assertTrue(c.skipTo(2, 10, kdf).skipped.isEmpty())
        assertTrue(c.skipTo(0, 10, kdf).skipped.isEmpty())
        c.skipTo(12, 10, kdf) // gap = 10, на границата
        assertFailsWith<ProtocolError.SkippedWindowExceeded> { c.skipTo(13, 10, kdf) }
        assertFailsWith<ProtocolError.MalformedPacket> { c.skipTo(-1, 10, kdf) }
    }
}
