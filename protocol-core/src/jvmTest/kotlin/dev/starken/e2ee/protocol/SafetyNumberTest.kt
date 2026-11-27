package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.JcaSha512
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SafetyNumberTest {
    private val gen = SafetyNumberGenerator(JcaSha512())

    // Публичният тестов вектор на libsignal (NumericFingerprintGeneratorTest, displayable fingerprint v1).
    // Ключовете са 32-байтовите Curve25519 ключове БЕЗ type byte 0x05 — той се добавя от генератора.
    private val aliceKey = PublicKeyBytes("06863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868".hexToByteArray())
    private val bobKey = PublicKeyBytes("f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b".hexToByteArray())
    private val aliceId = "+14152222222"
    private val bobId = "+14153333333"

    @Test
    fun matchesLibsignalGoldenVector() {
        assertEquals("300354477692869396892869876765", gen.fingerprint(aliceId.encodeToByteArray(), aliceKey))
        assertEquals("458257569162576843440918079131", gen.fingerprint(bobId.encodeToByteArray(), bobKey))
        assertEquals(
            "300354477692869396892869876765458257569162576843440918079131",
            gen.generate(aliceId, aliceKey, bobId, bobKey).digits,
        )
    }

    @Test
    fun bothSidesComputeTheSameNumber() {
        assertEquals(gen.generate(aliceId, aliceKey, bobId, bobKey), gen.generate(bobId, bobKey, aliceId, aliceKey))
    }

    @Test
    fun anyChangeChangesTheNumber() {
        val base = gen.generate(aliceId, aliceKey, bobId, bobKey)
        assertNotEquals(base, gen.generate(aliceId, aliceKey, bobId, aliceKey))
        assertNotEquals(base, gen.generate(aliceId, aliceKey, "+14154444444", bobKey))
    }

    @Test
    fun formattingIsTwelveGroupsOfFiveDigits() {
        val n = gen.generate(aliceId, aliceKey, bobId, bobKey)
        assertEquals(SafetyNumber.LENGTH, n.digits.length)
        assertTrue(n.digits.all { it in '0'..'9' })
        val groups = n.formatted().split(" ")
        assertEquals(12, groups.size)
        assertTrue(groups.all { it.length == 5 })
        assertEquals("30035 44776 92869 39689 28698 76765 45825 75691 62576 84344 09180 79131", n.formatted())
    }
}
