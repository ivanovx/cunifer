@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import org.khronos.webgl.Uint8Array
import org.khronos.webgl.get
import org.khronos.webgl.set

internal fun ByteArray.toUint8Array(): Uint8Array {
    val out = Uint8Array(size)
    for (i in indices) out[i] = this[i]
    return out
}

internal fun Uint8Array.toByteArrayCopy(): ByteArray = ByteArray(length) { this[it] }

/** Зануляване на JS буфер (не гарантира, че JS енджинът не е правил копия — вж. README). */
internal fun Uint8Array.wipe() {
    for (i in 0 until length) this[i] = 0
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
