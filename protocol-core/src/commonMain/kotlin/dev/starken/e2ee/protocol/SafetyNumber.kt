package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.Sha512

/** 60 цифри (12 групи по 5), еднакви и при двете страни. */
public class SafetyNumber internal constructor(public val digits: String) {
    public fun formatted(): String = digits.chunked(GROUP).joinToString(" ")

    override fun equals(other: Any?): Boolean = other is SafetyNumber && digits == other.digits

    override fun hashCode(): Int = digits.hashCode()

    override fun toString(): String = formatted()

    public companion object {
        public const val GROUP: Int = 5
        public const val LENGTH: Int = 60
    }
}

/**
 * Safety number, съвместим със Signal (libsignal `NumericFingerprintGenerator`, displayable fingerprint).
 * Проверен срещу публичния тестов вектор на libsignal (виж SafetyNumberTest).
 *
 * За всяка страна:
 * ```
 * key33 = 0x05 || identityKey[32]                     (Signal сериализира Curve25519 ключ с type byte 0x05)
 * h0    = u16be(0) || key33 || stableIdentifier        (fingerprint version = 0)
 * h(i+1)= SHA-512(h(i) || key33)                       (5200 итерации)
 * цифри = 6 x ( big-endian число от 5 байта на h (първите 30 байта) mod 100000, допълнено до 5 цифри )
 * ```
 * Двата 30-цифрени низа се подреждат лексикографски и се слепват.
 *
 * ВАЖНО за реална съвместимост със Signal клиент:
 *  - [stableIdentifier] е байтовете, които ползва приложението (при Signal: E.164 номер като UTF-8 или ACI);
 *  - ключът трябва да е Curve25519 идентичният ключ, какъвто е в Signal. В нашия модел това е
 *    `IdentityPublicKeys.dhKey` (X25519), НЕ Ed25519 `signingKey` — Ed25519 ключ дава други цифри.
 */
public class SafetyNumberGenerator(
    private val sha512: Sha512,
    private val iterations: Int = DEFAULT_ITERATIONS,
) {
    init {
        require(iterations >= 1) { "iterations must be positive" }
    }

    public fun fingerprint(stableIdentifier: ByteArray, identityKey: PublicKeyBytes): String {
        val key33 = Bytes.concat(byteArrayOf(DJB_TYPE), identityKey.copyBytes())
        var h = Bytes.concat(Bytes.u16be(FINGERPRINT_VERSION), key33, stableIdentifier)
        repeat(iterations) { h = sha512.digest(Bytes.concat(h, key33)) }
        val out = StringBuilder(DIGITS_PER_PARTY)
        for (chunk in 0 until CHUNKS) {
            var v = 0L
            for (j in 0 until CHUNK_BYTES) v = (v shl 8) or (h[chunk * CHUNK_BYTES + j].toLong() and 0xFF)
            out.append((v % MODULUS).toString().padStart(DIGITS_PER_CHUNK, '0'))
        }
        return out.toString()
    }

    public fun generate(
        localStableIdentifier: ByteArray,
        localIdentityKey: PublicKeyBytes,
        remoteStableIdentifier: ByteArray,
        remoteIdentityKey: PublicKeyBytes,
    ): SafetyNumber {
        val local = fingerprint(localStableIdentifier, localIdentityKey)
        val remote = fingerprint(remoteStableIdentifier, remoteIdentityKey)
        return SafetyNumber(if (local <= remote) local + remote else remote + local)
    }

    /** Удобство: stable identifier като UTF-8 низ (напр. E.164 номер). */
    public fun generate(
        localStableIdentifier: String,
        localIdentityKey: PublicKeyBytes,
        remoteStableIdentifier: String,
        remoteIdentityKey: PublicKeyBytes,
    ): SafetyNumber =
        generate(
            localStableIdentifier.encodeToByteArray(), localIdentityKey,
            remoteStableIdentifier.encodeToByteArray(), remoteIdentityKey,
        )

    public companion object {
        public const val DEFAULT_ITERATIONS: Int = 5_200
        private const val FINGERPRINT_VERSION = 0
        private const val DJB_TYPE: Byte = 0x05
        private const val CHUNKS = 6
        private const val CHUNK_BYTES = 5
        private const val DIGITS_PER_CHUNK = 5
        private const val DIGITS_PER_PARTY = CHUNKS * DIGITS_PER_CHUNK
        private const val MODULUS = 100_000L
    }
}
