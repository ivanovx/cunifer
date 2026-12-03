package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.SecureRandomSource
import java.security.SecureRandom

public class JcaSecureRandomSource(private val random: SecureRandom = SecureRandom()) : SecureRandomSource {
    override fun nextBytes(length: Int): ByteArray {
        require(length >= 0)
        return ByteArray(length).also(random::nextBytes)
    }

    override fun fillBytes(target: ByteArray, offset: Int, length: Int) {
        require(offset >= 0 && length >= 0 && offset + length <= target.size) { "range out of bounds" }
        val tmp = nextBytes(length)
        tmp.copyInto(target, offset)
        tmp.fill(0)
    }
}
