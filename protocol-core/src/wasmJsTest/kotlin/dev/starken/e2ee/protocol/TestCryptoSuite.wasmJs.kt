package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.wasm.SodiumCryptoSuite

actual suspend fun testCryptoSuite(): CryptoSuite = SodiumCryptoSuite.create()
