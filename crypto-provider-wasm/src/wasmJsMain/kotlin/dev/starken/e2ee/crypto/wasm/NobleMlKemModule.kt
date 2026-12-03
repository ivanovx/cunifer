@file:JsModule("@noble/post-quantum/ml-kem.js")
@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.JsModule

internal external interface NobleMlKemKeyPair : JsAny {
    val publicKey: Uint8Array
    val secretKey: Uint8Array
}

internal external interface NobleMlKemEncapsulation : JsAny {
    val cipherText: Uint8Array
    val sharedSecret: Uint8Array
}

internal external interface NobleMlKem768Api : JsAny {
    fun keygen(seed: Uint8Array): NobleMlKemKeyPair

    fun encapsulate(publicKey: Uint8Array, message: Uint8Array): NobleMlKemEncapsulation

    fun decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array
}

internal external val ml_kem768: NobleMlKem768Api
