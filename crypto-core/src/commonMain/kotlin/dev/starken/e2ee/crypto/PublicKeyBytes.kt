package dev.starken.e2ee.crypto

/** Публичен ключ с фиксирана дължина (X25519 / Ed25519 = 32 байта). */
public class PublicKeyBytes(bytes: ByteArray) {
    private val data: ByteArray = bytes.also { require(it.size == SIZE) { "Public key must be $SIZE bytes" } }.copyOf()

    public fun copyBytes(): ByteArray = data.copyOf()

    override fun equals(other: Any?): Boolean = other is PublicKeyBytes && ConstantTime.contentEquals(data, other.data)

    override fun hashCode(): Int = data.contentHashCode()

    override fun toString(): String = "PublicKeyBytes(${data.toHexString()})"

    public companion object {
        public const val SIZE: Int = 32
    }
}
