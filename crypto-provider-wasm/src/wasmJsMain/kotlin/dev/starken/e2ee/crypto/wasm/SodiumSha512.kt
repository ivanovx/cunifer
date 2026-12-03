@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.Sha512

internal class SodiumSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray =
        sodium.crypto_hash_sha512(data.toUint8Array()).toByteArrayCopy()
}
