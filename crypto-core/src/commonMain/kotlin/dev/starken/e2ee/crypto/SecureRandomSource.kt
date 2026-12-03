package dev.starken.e2ee.crypto

public interface SecureRandomSource {
    public fun nextBytes(length: Int): ByteArray

    public fun fillBytes(target: ByteArray, offset: Int, length: Int)
}
