@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.SecureRandomSource

internal class SodiumRandomSource : SecureRandomSource {
    override fun nextBytes(length: Int): ByteArray {
        require(length >= 0)
        if (length == 0) return ByteArray(0)
        val js = sodium.randombytes_buf(length)
        val out = js.toByteArrayCopy()
        js.wipe()
        return out
    }

    override fun fillBytes(target: ByteArray, offset: Int, length: Int) {
        require(offset >= 0 && length >= 0 && offset + length <= target.size) { "range out of bounds" }
        val tmp = nextBytes(length)
        tmp.copyInto(target, offset)
        tmp.fill(0)
    }
}
