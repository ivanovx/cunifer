package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.Sha256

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
 * Safety number v1 (НЕ е съвместим със Signal). За всяка страна:
 *
 * ```
 * h0 = SHA256("starken-e2ee/safety-number" || u16(1) || identityKey || u32(len) || userId)
 * h(i+1) = SHA256(h(i) || identityKey)           (iterations пъти, по подразбиране 5200)
 * цифри = 6 x ( 40-битово big-endian число от 5 байта на h  mod 100000, допълнено до 5 цифри )
 * ```
 * Двата 30-цифрени низа се подреждат лексикографски и се слепват — резултатът не зависи от страната.
 * Идентификаторът е userId (не deviceId): safety number описва идентичността на човека, не устройството.
 */
public class SafetyNumberGenerator(
    private val sha256: Sha256,
    private val iterations: Int = DEFAULT_ITERATIONS,
) {
    init {
        require(iterations >= 1) { "iterations must be positive" }
    }

    public fun fingerprint(userId: String, identityKey: PublicKeyBytes): String {
        val key = identityKey.copyBytes()
        val user = userId.encodeToByteArray()
        var h = sha256.digest(Bytes.concat(LABEL, Bytes.u16be(VERSION), key, Bytes.u32be(user.size), user))
        repeat(iterations) { h = sha256.digest(Bytes.concat(h, key)) }
        val out = StringBuilder(DIGITS_PER_PARTY)
        for (chunk in 0 until CHUNKS) {
            var v = 0L
            for (j in 0 until CHUNK_BYTES) v = (v shl 8) or (h[chunk * CHUNK_BYTES + j].toLong() and 0xFF)
            out.append((v % MODULUS).toString().padStart(DIGITS_PER_CHUNK, '0'))
        }
        return out.toString()
    }

    public fun generate(
        localUserId: String,
        localIdentityKey: PublicKeyBytes,
        remoteUserId: String,
        remoteIdentityKey: PublicKeyBytes,
    ): SafetyNumber {
        val a = fingerprint(localUserId, localIdentityKey)
        val b = fingerprint(remoteUserId, remoteIdentityKey)
        return SafetyNumber(if (a <= b) a + b else b + a)
    }

    public companion object {
        public const val DEFAULT_ITERATIONS: Int = 5_200
        private const val VERSION = 1
        private const val CHUNKS = 6
        private const val CHUNK_BYTES = 5
        private const val DIGITS_PER_CHUNK = 5
        private const val DIGITS_PER_PARTY = CHUNKS * DIGITS_PER_CHUNK
        private const val MODULUS = 100_000L
        private val LABEL: ByteArray = "starken-e2ee/safety-number".encodeToByteArray()
    }
}
