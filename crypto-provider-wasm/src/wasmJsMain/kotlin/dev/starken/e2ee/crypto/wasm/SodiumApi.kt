@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import kotlin.js.JsAny
import kotlin.js.Promise

internal external interface Uint8Array : JsAny {
    val length: Int
}

internal external interface SodiumKeyPair : JsAny {
    val publicKey: Uint8Array
    val privateKey: Uint8Array
}

/** Подмножеството на libsodium-wrappers-sumo, което ползваме. */
internal external interface SodiumApi : JsAny {
    val ready: Promise<JsAny?>

    fun randombytes_buf(length: Int): Uint8Array

    fun crypto_scalarmult_base(privateKey: Uint8Array): Uint8Array

    fun crypto_scalarmult(privateKey: Uint8Array, publicKey: Uint8Array): Uint8Array

    fun crypto_sign_seed_keypair(seed: Uint8Array): SodiumKeyPair

    fun crypto_sign_detached(message: Uint8Array, privateKey: Uint8Array): Uint8Array

    fun crypto_sign_verify_detached(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Boolean

    fun crypto_aead_chacha20poly1305_ietf_encrypt(
        message: Uint8Array,
        additionalData: Uint8Array?,
        secretNonce: Uint8Array?,
        publicNonce: Uint8Array,
        key: Uint8Array,
    ): Uint8Array

    fun crypto_aead_chacha20poly1305_ietf_decrypt(
        secretNonce: Uint8Array?,
        ciphertext: Uint8Array,
        additionalData: Uint8Array?,
        publicNonce: Uint8Array,
        key: Uint8Array,
    ): Uint8Array

    fun crypto_hash_sha256(message: Uint8Array): Uint8Array

    fun crypto_hash_sha512(message: Uint8Array): Uint8Array
}
