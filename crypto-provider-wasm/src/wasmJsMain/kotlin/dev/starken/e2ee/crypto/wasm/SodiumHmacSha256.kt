@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.HmacSha256

/**
 * HMAC-SHA256 (RFC 2104) върху `crypto_hash_sha256`; libsodium.js не излага HMAC с променлива дължина на ключа.
 */
internal class SodiumHmacSha256 : HmacSha256 {
    override fun mac(key: ByteArray, data: ByteArray): ByteArray {
        val hashedKey = if (key.size > BLOCK) sha256(key) else null
        val block = ByteArray(BLOCK)
        (hashedKey ?: key).copyInto(block)
        val inner = ByteArray(BLOCK) { (block[it].toInt() xor 0x36).toByte() }
        val outer = ByteArray(BLOCK) { (block[it].toInt() xor 0x5c).toByte() }
        val innerInput = Bytes.concat(inner, data)
        val innerHash = sha256(innerInput)
        val outerInput = Bytes.concat(outer, innerHash)
        val result = sha256(outerInput)
        for (a in listOf(hashedKey ?: ByteArray(0), block, inner, outer, innerInput, innerHash, outerInput)) a.fill(0)
        return result
    }

    private fun sha256(input: ByteArray): ByteArray =
        sodium.crypto_hash_sha256(input.toUint8Array()).toByteArrayCopy()

    private companion object {
        const val BLOCK = 64
    }
}
