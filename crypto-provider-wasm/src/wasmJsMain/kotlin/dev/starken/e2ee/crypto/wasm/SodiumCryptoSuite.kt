@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.HkdfSha256
import kotlinx.coroutines.await

/**
 * Cipher suite за браузъра (Kotlin/Wasm + libsodium): X25519, Ed25519, HKDF-SHA256, SHA-512, ChaCha20-Poly1305.
 * `suiteId` = 2. Другите платформи трябва да конфигурират същия suite.
 */
public object SodiumCryptoSuite {
    public const val SUITE_ID: Int = 2

    /** Зарежда и инициализира libsodium. Вика се веднъж при старт, преди всякаква друга операция. */
    public suspend fun create(): CryptoSuite {
        default.ready.await()
        val random = SodiumRandomSource()
        return CryptoSuite(
            suiteId = SUITE_ID,
            keyAgreement = SodiumKeyAgreement(),
            signer = SodiumEd25519Signer(),
            verifier = SodiumEd25519Verifier(),
            kdf = HkdfSha256(SodiumHmacSha256()),
            sha512 = SodiumSha512(),
            aead = SodiumChaCha20Poly1305(),
            random = random,
            mlKem768 = NobleMlKem768(random),
        )
    }
}
