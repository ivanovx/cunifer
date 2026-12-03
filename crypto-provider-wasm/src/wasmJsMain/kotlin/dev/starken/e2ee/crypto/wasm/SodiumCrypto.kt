@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.HkdfSha256
import dev.starken.e2ee.crypto.HmacSha256
import dev.starken.e2ee.crypto.KeyAgreement
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.SecureRandomSource
import dev.starken.e2ee.crypto.SignatureVerifier
import dev.starken.e2ee.crypto.Signer
import dev.starken.e2ee.crypto.Sha512
import kotlinx.coroutines.await

private val sodium: SodiumApi get() = default

private const val KEY_SIZE = 32

/** X25519 през libsodium. `crypto_scalarmult` отхвърля слаби (нискоредови) точки; нулевият резултат се проверява и тук. */
internal class SodiumKeyAgreement : KeyAgreement {
    override fun generateKeyPair(): KeyPairBytes {
        try {
            val seedJs = sodium.randombytes_buf(KEY_SIZE)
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
                    peerPublicKey.copyBytes().useJs { publicJs -> sodium.crypto_scalarmult(secretJs, publicJs).toByteArrayCopy() }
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

/**
 * Ed25519 през libsodium. Частният ключ при нас е 32-байтов seed (RFC 8032); libsodium иска 64-байтов ключ,
 * затова се извежда от seed-а при всеки подпис (`crypto_sign_seed_keypair`) — съвместимо с JCA и детерминирано.
 */
internal class SodiumEd25519Signer : Signer {
    override fun generateKeyPair(): KeyPairBytes {
        try {
            val seedJs = sodium.randombytes_buf(KEY_SIZE)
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

/** ChaCha20-Poly1305 IETF (RFC 8439): suiteId 2. AES-GCM не се предлага в WASM билда на libsodium. */
internal class SodiumChaCha20Poly1305 : AeadCipher {
    override fun encrypt(key: SecretBytes, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == AeadCipher.KEY_SIZE) { "AEAD key must be ${AeadCipher.KEY_SIZE} bytes" }
        require(nonce.size == AeadCipher.NONCE_SIZE) { "AEAD nonce must be ${AeadCipher.NONCE_SIZE} bytes" }
        try {
            return key.withBytes { keyBytes ->
                keyBytes.useJs { keyJs ->
                    plaintext.useJs { plaintextJs ->
                        sodium.crypto_aead_chacha20poly1305_ietf_encrypt(plaintextJs, aad.toUint8Array(), null, nonce.toUint8Array(), keyJs)
                            .toByteArrayCopy()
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
            // libsodium хвърля при невалиден таг; друг тип грешка не можем да различим надеждно
            throw CryptoException.AeadAuthenticationFailed(cause = e)
        }
    }
}

internal class SodiumSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray = sodium.crypto_hash_sha512(data.toUint8Array()).toByteArrayCopy()
}

/**
 * HMAC-SHA256 (RFC 2104) върху `crypto_hash_sha256` — libsodium.js не излага HMAC с променлива дължина на ключа.
 * Проверена с RFC 4231 (вкл. ключ, по-дълъг от блока) в [dev.starken.e2ee.crypto.conformance.CryptoConformance].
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

    private fun sha256(input: ByteArray): ByteArray = sodium.crypto_hash_sha256(input.toUint8Array()).toByteArrayCopy()

    private companion object {
        const val BLOCK = 64
    }
}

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

/**
 * Cipher suite за браузъра (Kotlin/Wasm + libsodium): X25519, Ed25519, HKDF-SHA256, SHA-512, ChaCha20-Poly1305.
 * `suiteId` = 2. За да комуникира с други платформи, СЪЩИЯТ suite (2) трябва да е конфигуриран и там
 * (`JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)`) — suiteId е вързан в AAD и подписите, така че
 * несъвместим suite се проваля с ясна грешка.
 */
public object SodiumCryptoSuite {
    public const val SUITE_ID: Int = 2

    /** Зарежда и инициализира libsodium. Вика се веднъж при старт, преди всякаква друга операция. */
    public suspend fun create(): CryptoSuite {
        default.ready.await()
        return CryptoSuite(
            suiteId = SUITE_ID,
            keyAgreement = SodiumKeyAgreement(),
            signer = SodiumEd25519Signer(),
            verifier = SodiumEd25519Verifier(),
            kdf = HkdfSha256(SodiumHmacSha256()),
            sha512 = SodiumSha512(),
            aead = SodiumChaCha20Poly1305(),
            random = SodiumRandomSource(),
        )
    }
}
