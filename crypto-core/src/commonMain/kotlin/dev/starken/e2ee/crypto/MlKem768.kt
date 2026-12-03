package dev.starken.e2ee.crypto

public class MlKem768PublicKey(bytes: ByteArray) {
    private val data: ByteArray = bytes.also {
        require(it.size == PUBLIC_KEY_SIZE) { "ML-KEM-768 public key must be $PUBLIC_KEY_SIZE bytes" }
    }.copyOf()

    public val size: Int get() = data.size

    public fun copyBytes(): ByteArray = data.copyOf()

    override fun equals(other: Any?): Boolean = other is MlKem768PublicKey && ConstantTime.contentEquals(data, other.data)

    override fun hashCode(): Int = data.contentHashCode()

    override fun toString(): String = "MlKem768PublicKey(size=$size)"

    public companion object {
        public const val PUBLIC_KEY_SIZE: Int = 1184
    }
}

public class MlKem768KeyPair(
    public val publicKey: MlKem768PublicKey,
    public val privateKey: SecretBytes,
) : AutoCloseable {
    init {
        require(privateKey.size == PRIVATE_KEY_SIZE) { "ML-KEM-768 private key must be $PRIVATE_KEY_SIZE bytes" }
    }

    override fun close(): Unit = privateKey.wipe()

    public companion object {
        public const val PRIVATE_KEY_SIZE: Int = 2400
    }
}

public class MlKem768Encapsulation(
    ciphertext: ByteArray,
    public val sharedSecret: SecretBytes,
) {
    private val data: ByteArray = ciphertext.also {
        require(it.size == CIPHERTEXT_SIZE) { "ML-KEM-768 ciphertext must be $CIPHERTEXT_SIZE bytes" }
    }.copyOf()

    init {
        require(sharedSecret.size == SHARED_SECRET_SIZE) { "ML-KEM-768 shared secret must be $SHARED_SECRET_SIZE bytes" }
    }

    public val ciphertext: ByteArray get() = data.copyOf()

    public companion object {
        public const val CIPHERTEXT_SIZE: Int = 1088
        public const val SHARED_SECRET_SIZE: Int = 32
    }
}

/** FIPS 203 ML-KEM-768. Implementations must use the injected cryptographic random source for all coins. */
public interface MlKem768 {
    public fun generateKeyPair(): MlKem768KeyPair

    public fun encapsulate(publicKey: MlKem768PublicKey): MlKem768Encapsulation

    /** ML-KEM uses implicit rejection: a same-length invalid ciphertext returns a pseudorandom secret. */
    public fun decapsulate(ciphertext: ByteArray, privateKey: SecretBytes): SecretBytes
}
