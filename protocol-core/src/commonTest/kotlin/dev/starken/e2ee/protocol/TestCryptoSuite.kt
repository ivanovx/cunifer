package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite

/**
 * Платформен cipher suite за общите тестове. И на двете платформи е suiteId 2 (ChaCha20-Poly1305), защото
 * браузърният libsodium няма AES-GCM — така едни и същи тестове проверяват едно и също поведение.
 */
expect suspend fun testCryptoSuite(): CryptoSuite
