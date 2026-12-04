package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.protocol.ProtocolError
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

internal fun containsRun(haystack: ByteArray, value: Int, run: Int): Boolean {
    var streak = 0
    for (b in haystack) {
        streak = if (b.toInt() and 0xFF == value) streak + 1 else 0
        if (streak >= run) return true
    }
    return false
}

class AtRestProtectorTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
    private val plaintext = ByteArray(64) { 0x5A }

    @Test
    fun roundTripAndNoPlaintextLeak() {
        val sealed = protector.seal(plaintext, "sessions|ab.1")
        assertFalse(containsRun(sealed, 0x5A, 16))
        assertContentEquals(plaintext, protector.open(sealed, "sessions|ab.1"))
    }

    @Test
    fun sealingTwiceGivesDifferentBlobs() {
        assertNotEquals(
            protector.seal(plaintext, "c").toHexString(),
            protector.seal(plaintext, "c").toHexString(),
        )
    }

    @Test
    fun aBlobCannotBeMovedToAnotherSlot() {
        val sealed = protector.seal(plaintext, "sessions|ab.1")
        assertFailsWith<ProtocolError.StorageError> { protector.open(sealed, "sessions|ab.2") }
    }

    @Test
    fun wrongKeyAndTamperingAreStorageErrors() {
        val sealed = protector.seal(plaintext, "c")
        val other = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        assertFailsWith<ProtocolError.StorageError> { other.open(sealed, "c") }
        for (index in listOf(0, 1, 10, 17, sealed.size - 1)) {
            val tampered = sealed.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertFailsWith<ProtocolError.StorageError>("byte $index") { protector.open(tampered, "c") }
        }
    }

    @Test
    fun tooShortBlobsAreStorageErrors() {
        assertFailsWith<ProtocolError.StorageError> { protector.open(ByteArray(0), "c") }
        assertFailsWith<ProtocolError.StorageError> { protector.open(ByteArray(20), "c") }
    }
}
