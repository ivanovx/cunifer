@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.Signer

/**
 * Ed25519 през libsodium. Частният ключ е 32-байтов seed; 64-байтовият libsodium ключ се извежда при подпис.
 */
internal class SodiumEd25519Signer : Signer {
    override fun generateKeyPair(): KeyPairBytes {
        try {
            val seedJs = sodium.randombytes_buf(SODIUM_KEY_SIZE)
            val seed = seedJs.toByteArrayCopy()
            seedJs.wipe()
            val publicKey = seed.useJs { seedArray ->
                val pair = sodium.crypto_sign_seed_keypair(seedArray)
                val pub = pair.publicKey.toByteArrayCopy()
                pair.privateKey.wipe()
                pub
            }
            return KeyPairBytes(SecretBytes.adopt(seed), PublicKeyBytes(publicKey))
        } catch (e: Throwable) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }

    override fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray {
        val payload = domain.signingPayload(message)
        try {
            return privateKey.withBytes { seed ->
                seed.useJs { seedJs ->
                    val pair = sodium.crypto_sign_seed_keypair(seedJs)
                    try {
                        sodium.crypto_sign_detached(payload.toUint8Array(), pair.privateKey).toByteArrayCopy()
                    } finally {
                        pair.privateKey.wipe()
                    }
                }
            }
        } catch (e: Throwable) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }
}
