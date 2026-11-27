package dev.starken.e2ee.crypto

/** HKDF-SHA256 (RFC 5869) върху произволна [HmacSha256] имплементация — чист Kotlin, без платформена зависимост. */
public class HkdfSha256(private val hmac: HmacSha256) : KeyDerivationFunction {
    override fun derive(ikm: SecretBytes, domain: DomainContext, outputLength: Int): SecretBytes {
        require(outputLength in 1..MAX_OUTPUT) { "outputLength must be 1..$MAX_OUTPUT" }
        val info = domain.encodeInfo()
        return ikm.withBytes { ikmBytes ->
            val prk = extract(domain.saltOrNull(), ikmBytes)
            try {
                SecretBytes.adopt(expand(prk, info, outputLength))
            } finally {
                prk.fill(0)
            }
        }
    }

    public fun extract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        val key = if (salt == null || salt.isEmpty()) ByteArray(HASH_LEN) else salt
        return hmac.mac(key, ikm)
    }

    public fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(prk.size >= HASH_LEN) { "PRK too short" }
        require(length in 1..MAX_OUTPUT) { "length must be 1..$MAX_OUTPUT" }
        val blocks = (length + HASH_LEN - 1) / HASH_LEN
        val okm = ByteArray(length)
        var previous = ByteArray(0)
        var position = 0
        for (i in 1..blocks) {
            val input = Bytes.concat(previous, info, byteArrayOf(i.toByte()))
            val next = hmac.mac(prk, input)
            input.fill(0)
            previous.fill(0)
            previous = next
            val take = minOf(HASH_LEN, length - position)
            previous.copyInto(okm, position, 0, take)
            position += take
        }
        previous.fill(0)
        return okm
    }

    public companion object {
        public const val HASH_LEN: Int = 32
        public const val MAX_OUTPUT: Int = 255 * HASH_LEN
    }
}
