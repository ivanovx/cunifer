package dev.starken.e2ee.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DomainContextTest {
    @Test
    fun encodingIsDeterministic() {
        val a = DomainContext(1, "ratchet/root", byteArrayOf(1, 2, 3))
        val b = DomainContext(1, "ratchet/root", byteArrayOf(1, 2, 3))
        assertContentEquals(a.encodeInfo(), b.encodeInfo())
    }

    @Test
    fun purposeAndContextBoundariesAreUnambiguous() {
        val a = DomainContext(1, "ab", "c".encodeToByteArray())
        val b = DomainContext(1, "a", "bc".encodeToByteArray())
        assertFalse(a.encodeInfo().contentEquals(b.encodeInfo()))
    }

    @Test
    fun versionChangesEncoding() {
        assertFalse(DomainContext(1, "x").encodeInfo().contentEquals(DomainContext(2, "x").encodeInfo()))
    }

    @Test
    fun signingPayloadIsBoundToDomain() {
        val m = "msg".encodeToByteArray()
        val p1 = DomainContext(1, "sig/signed-prekey").signingPayload(m)
        val p2 = DomainContext(1, "sig/prekey-bundle").signingPayload(m)
        assertFalse(p1.contentEquals(p2))
    }

    @Test
    fun rejectsInvalidParameters() {
        assertFailsWith<IllegalArgumentException> { DomainContext(256, "x") }
        assertFailsWith<IllegalArgumentException> { DomainContext(1, "") }
    }
}

class SecretBytesTest {
    @Test
    fun wipeZeroesAndInvalidates() {
        val raw = byteArrayOf(1, 2, 3)
        val s = SecretBytes.adopt(raw)
        s.wipe()
        assertTrue(s.isWiped)
        assertContentEquals(byteArrayOf(0, 0, 0), raw)
        assertFailsWith<IllegalStateException> { s.copyBytes() }
    }

    @Test
    fun constantTimeEqualsComparesContent() {
        assertTrue(SecretBytes.copyOf(byteArrayOf(1, 2)).constantTimeEquals(SecretBytes.copyOf(byteArrayOf(1, 2))))
        assertFalse(SecretBytes.copyOf(byteArrayOf(1, 2)).constantTimeEquals(SecretBytes.copyOf(byteArrayOf(1, 3))))
    }

    @Test
    fun toStringNeverLeaksContent() {
        assertFalse(SecretBytes.copyOf(byteArrayOf(0x41, 0x42)).toString().contains("41"))
    }
}
