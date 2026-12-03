package dev.starken.e2ee.crypto.wasm

import dev.starken.e2ee.crypto.conformance.CryptoConformance
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

/** Същите known-answer тестове като на JVM провайдъра: ако минават и на двете места, платформите са съвместими. */
class SodiumConformanceTest {
    @Test
    fun fullSuite() = runTest {
        val suite = SodiumCryptoSuite.create()
        CryptoConformance.checkSuite(suite)
        CryptoConformance.checkChaCha20Poly1305(suite.aead)
    }

    @Test
    fun hmacSha256() = runTest {
        SodiumCryptoSuite.create() // инициализира libsodium
        CryptoConformance.checkHmac(SodiumHmacSha256())
    }

    @Test
    fun mlKem768KnownAnswerAndInterop() = runTest {
        SodiumCryptoSuite.create()
        CryptoConformance.checkMlKem768KeyGenKat(::NobleMlKem768, SodiumHmacSha256())
        CryptoConformance.checkMlKem768InteroperabilityKat(::NobleMlKem768, SodiumHmacSha256())
    }
}
