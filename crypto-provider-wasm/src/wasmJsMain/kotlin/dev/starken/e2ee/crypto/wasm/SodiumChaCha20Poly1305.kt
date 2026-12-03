@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.SecretBytes

/** ChaCha20-Poly1305 IETF (RFC 8439): suiteId 2. AES-GCM не се предлага в WASM билда на libsodium. */
internal class SodiumChaCha20Poly1305 : AeadCipher {
    override fun encrypt(key: SecretBytes, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == AeadCipher.KEY_SIZE) { "AEAD key must be ${AeadCipher.KEY_SIZE} bytes" }
        require(nonce.size == AeadCipher.NONCE_SIZE) { "AEAD nonce must be ${AeadCipher.NONCE_SIZE} bytes" }
        try {
            return key.withBytes { keyBytes ->
                keyBytes.useJs { keyJs ->
                    plaintext.useJs { plaintextJs ->
                        sodium.crypto_aead_chacha20poly1305_ietf_encrypt(
                            plaintextJs, aad.toUint8Array(), null, nonce.toUint8Array(), keyJs,
                        ).toByteArrayCopy()
                    }
                }
            }
        } catch (e: Throwable) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }

    override fun decrypt(key: SecretBytes, nonce: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == AeadCipher.KEY_SIZE) { "AEAD key must be ${AeadCipher.KEY_SIZE} bytes" }
        require(nonce.size == AeadCipher.NONCE_SIZE) { "AEAD nonce must be ${AeadCipher.NONCE_SIZE} bytes" }
        if (ciphertextWithTag.size < AeadCipher.TAG_SIZE) throw CryptoException.AeadAuthenticationFailed()
        try {
            return key.withBytes { keyBytes ->
                keyBytes.useJs { keyJs ->
                    val plaintextJs = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(
                        null, ciphertextWithTag.toUint8Array(), aad.toUint8Array(), nonce.toUint8Array(), keyJs,
                    )
                    val plaintext = plaintextJs.toByteArrayCopy()
                    plaintextJs.wipe()
                    plaintext
                }
            }
        } catch (e: Throwable) {
            throw CryptoException.AeadAuthenticationFailed(cause = e)
        }
    }
}
