package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.JcaSha256
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class SafetyNumberTest {
    private val gen = SafetyNumberGenerator(JcaSha256())
    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })

    // Вектори, изчислени НЕЗАВИСИМО с Python hashlib по алгоритъма от KDoc на SafetyNumberGenerator.
    @Test
    fun goldenVectors() {
        assertEquals("356506716364549033774975407500", gen.fingerprint("alice", key(1)))
        assertEquals("791048883620488336114037024884", gen.fingerprint("bob", key(2)))
        assertEquals(
            "356506716364549033774975407500791048883620488336114037024884",
            gen.generate("alice", key(1), "bob", key(2)).digits,
        )
        assertEquals("413871039677217861492434947639", SafetyNumberGenerator(JcaSha256(), iterations = 1).fingerprint("alice", key(1)))
    }

    @Test
    fun bothSidesComputeTheSameNumber() {
        assertEquals(gen.generate("alice", key(1), "bob", key(2)), gen.generate("bob", key(2), "alice", key(1)))
    }

    @Test
    fun anyChangeChangesTheNumber() {
        val base = gen.generate("alice", key(1), "bob", key(2))
        assertNotEquals(base, gen.generate("alice", key(1), "bob", key(3)))
        assertNotEquals(base, gen.generate("alice", key(1), "carol", key(2)))
    }

    @Test
    fun formattingIsTwelveGroupsOfFiveDigits() {
        val n = gen.generate("alice", key(1), "bob", key(2))
        assertEquals(SafetyNumber.LENGTH, n.digits.length)
        assertTrue(n.digits.all { it in '0'..'9' })
        val groups = n.formatted().split(" ")
        assertEquals(12, groups.size)
        assertTrue(groups.all { it.length == 5 })
    }
}
