package dev.starken.e2ee.crypto

/**
 * Чувствителен материал (ключове, chain keys, DH изходи) с контролиран достъп и изрично зануляване.
 *
 * Класът умишлено НЕ е `data class` и няма `equals`/`hashCode`: ключове не се използват като
 * map ключове и не се сравняват с `==`. Използвай [constantTimeEquals].
 */
public class SecretBytes private constructor(private var data: ByteArray?) : AutoCloseable {
    public val size: Int get() = requireLive().size
    public val isWiped: Boolean get() = data == null

    /** Връща КОПИЕ; извикващият отговаря за зануляването му. */
    public fun copyBytes(): ByteArray = requireLive().copyOf()

    /** Дава временен достъп до вътрешния буфер без копиране. Не пази референцията извън [block]. */
    public fun <R> withBytes(block: (ByteArray) -> R): R = block(requireLive())

    public fun copy(): SecretBytes = SecretBytes(requireLive().copyOf())

    public fun constantTimeEquals(other: SecretBytes): Boolean =
        ConstantTime.contentEquals(requireLive(), other.requireLive())

    public fun wipe() {
        data?.fill(0)
        data = null
    }

    override fun close(): Unit = wipe()

    override fun toString(): String = "SecretBytes(size=${data?.size ?: 0}, wiped=$isWiped)"

    private fun requireLive(): ByteArray = checkNotNull(data) { "SecretBytes has been wiped" }

    public companion object {
        /** Копира [bytes]; оригиналът остава отговорност на извикващия. */
        public fun copyOf(bytes: ByteArray): SecretBytes = SecretBytes(bytes.copyOf())

        /** Поема собствеността върху [bytes] (без копие). Извикващият не бива да го ползва повече. */
        public fun adopt(bytes: ByteArray): SecretBytes = SecretBytes(bytes)
    }
}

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

public class KeyPairBytes(
    public val privateKey: SecretBytes,
    public val publicKey: PublicKeyBytes,
) : AutoCloseable {
    override fun close(): Unit = privateKey.wipe()
}
