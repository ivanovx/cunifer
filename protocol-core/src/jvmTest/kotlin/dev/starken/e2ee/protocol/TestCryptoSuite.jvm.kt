package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite

actual suspend fun testCryptoSuite(): CryptoSuite = JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
