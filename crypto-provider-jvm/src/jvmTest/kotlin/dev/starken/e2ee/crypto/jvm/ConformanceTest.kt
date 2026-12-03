package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.conformance.CryptoConformance
import kotlin.test.Test

/** Същите known-answer тестове, които минава и Wasm провайдърът — гаранция за взаимна съвместимост. */
class ConformanceTest {
    @Test
    fun aesGcmSuite() = CryptoConformance.checkSuite(JvmCryptoSuite.create(AeadKind.AES_256_GCM))

    @Test
    fun chaChaSuite() {
        val suite = JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
        CryptoConformance.checkSuite(suite)
        CryptoConformance.checkChaCha20Poly1305(suite.aead)
    }

    @Test
    fun hmacSha256() = CryptoConformance.checkHmac(JcaHmacSha256())

    @Test
    fun mlKem768KnownAnswerAndInterop() {
        CryptoConformance.checkMlKem768KeyGenKat(::JcaMlKem768, JcaHmacSha256())
        CryptoConformance.checkMlKem768InteroperabilityKat(::JcaMlKem768, JcaHmacSha256())
    }
}
