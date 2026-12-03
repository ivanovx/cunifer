@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal fun ByteArray.toUint8Array(): Uint8Array {
    val out = newUint8Array(size)
    for (i in indices) setUint8ArrayValue(out, i, this[i])
    return out
}

internal fun Uint8Array.toByteArrayCopy(): ByteArray = ByteArray(length) { uint8ArrayValue(this, it) }

/** Зануляване на JS буфер (не гарантира, че JS енджинът не е правил копия — вж. README). */
internal fun Uint8Array.wipe() {
    for (i in 0 until length) setUint8ArrayValue(this, i, 0)
}

/** Създава временен JS буфер, ползва го и го зануллява. */
internal inline fun <R> ByteArray.useJs(block: (Uint8Array) -> R): R {
    val js = toUint8Array()
    try {
        return block(js)
    } finally {
        js.wipe()
    }
}

private fun newUint8Array(length: Int): Uint8Array = js("new Uint8Array(length)")

private fun uint8ArrayValue(array: Uint8Array, index: Int): Byte = js("array[index]")

private fun setUint8ArrayValue(array: Uint8Array, index: Int, value: Byte) {
    js("array[index] = value")
}
