package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.SecretBytes
import java.security.GeneralSecurityException
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

public class JcaAeadCipher(private val kind: AeadKind) : AeadCipher {
    override fun encrypt(key: SecretBytes, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        try {
            return newCipher(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }

    override fun decrypt(key: SecretBytes, nonce: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray {
        if (ciphertextWithTag.size < AeadCipher.TAG_SIZE) throw CryptoException.AeadAuthenticationFailed()
        try {
            return newCipher(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertextWithTag)
        } catch (e: AEADBadTagException) {
            throw CryptoException.AeadAuthenticationFailed(cause = e)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }

    private fun newCipher(mode: Int, key: SecretBytes, nonce: ByteArray, aad: ByteArray): Cipher {
        require(key.size == AeadCipher.KEY_SIZE) { "AEAD key must be ${AeadCipher.KEY_SIZE} bytes" }
        require(nonce.size == AeadCipher.NONCE_SIZE) { "AEAD nonce must be ${AeadCipher.NONCE_SIZE} bytes" }
        val spec = key.withBytes { SecretKeySpec(it, kind.keyAlgorithm) }
        val params: AlgorithmParameterSpec = when (kind) {
            AeadKind.AES_256_GCM -> GCMParameterSpec(AeadCipher.TAG_SIZE * 8, nonce)
            AeadKind.CHACHA20_POLY1305 -> IvParameterSpec(nonce)
        }
        val cipher = Cipher.getInstance(kind.transformation)
        cipher.init(mode, spec, params)
        cipher.updateAAD(aad)
        return cipher
    }
}
