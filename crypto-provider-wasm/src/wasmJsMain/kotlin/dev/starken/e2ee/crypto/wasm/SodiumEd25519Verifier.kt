@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SignatureVerifier

internal class SodiumEd25519Verifier : SignatureVerifier {
    override fun verify(publicKey: PublicKeyBytes, message: ByteArray, signature: ByteArray, domain: DomainContext): Boolean {
        if (signature.size != SIGNATURE_SIZE) return false
        return try {
            sodium.crypto_sign_verify_detached(
                signature.toUint8Array(),
                domain.signingPayload(message).toUint8Array(),
                publicKey.copyBytes().toUint8Array(),
            )
        } catch (e: Throwable) {
            false
        }
    }

    private companion object {
        const val SIGNATURE_SIZE = 64
    }
}
