package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite

internal object Suites {
    private val cache = HashMap<Int, CryptoSuite>()

    @Synchronized
    fun forId(suiteId: Int): CryptoSuite =
        cache.getOrPut(suiteId) {
            when (suiteId) {
                1 -> JvmCryptoSuite.create(AeadKind.AES_256_GCM)
                2 -> JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
                else -> throw IllegalArgumentException("unsupported suite id")
            }
        }
}
