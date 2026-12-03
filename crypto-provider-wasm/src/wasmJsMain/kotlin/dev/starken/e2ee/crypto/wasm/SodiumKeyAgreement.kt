@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.KeyAgreement
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

/** X25519 през libsodium. `crypto_scalarmult` отхвърля слаби точки; нулевият резултат се проверява и тук. */
internal class SodiumKeyAgreement : KeyAgreement {
    override fun generateKeyPair(): KeyPairBytes {
        try {
            val seedJs = sodium.randombytes_buf(SODIUM_KEY_SIZE)
            val secret = seedJs.toByteArrayCopy()
            seedJs.wipe()
            val publicKey = secret.useJs { sodium.crypto_scalarmult_base(it).toByteArrayCopy() }
            return KeyPairBytes(SecretBytes.adopt(secret), PublicKeyBytes(publicKey))
        } catch (e: CryptoException) {
            throw e
        } catch (e: Throwable) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }

    override fun agree(privateKey: SecretBytes, peerPublicKey: PublicKeyBytes): SecretBytes {
        val shared = try {
            privateKey.withBytes { secret ->
                secret.useJs { secretJs ->
                    peerPublicKey.copyBytes().useJs { publicJs ->
                        sodium.crypto_scalarmult(secretJs, publicJs).toByteArrayCopy()
                    }
                }
            }
        } catch (e: Throwable) {
            throw CryptoException.InvalidPublicKey(cause = e)
        }
        if (ConstantTime.isAllZero(shared)) {
            shared.fill(0)
            throw CryptoException.InvalidPublicKey("Low-order point rejected")
        }
        return SecretBytes.adopt(shared)
    }
}
