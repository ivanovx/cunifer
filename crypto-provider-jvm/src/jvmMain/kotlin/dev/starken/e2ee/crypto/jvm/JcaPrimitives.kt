package dev.starken.e2ee.crypto.jvm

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
import dev.starken.e2ee.crypto.Sha512
import dev.starken.e2ee.crypto.SignatureVerifier
import dev.starken.e2ee.crypto.Signer
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.InvalidKeySpecException
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.crypto.KeyAgreement as JceKeyAgreement

/*
 * Забележка за JVM: JCA копира ключовия материал във вътрешни обекти (SecretKeySpec, PKCS#8 encodings),
 * които не могат да бъдат занулени надеждно. Това е ограничение на платформата; нашите буфери се зануляват
 * веднага след употреба. Native провайдърът (Milestone 3) премахва това ограничение.
 */

// Фиксирани ASN.1 префикси (RFC 8410) за суров 32-байтов ключ <-> PKCS#8 / X.509 SPKI.
private val X25519_PKCS8_PREFIX = "302e020100300506032b656e04220420".hexToByteArray()
private val X25519_SPKI_PREFIX = "302a300506032b656e032100".hexToByteArray()
private val ED25519_PKCS8_PREFIX = "302e020100300506032b657004220420".hexToByteArray()
private val ED25519_SPKI_PREFIX = "302a300506032b6570032100".hexToByteArray()
private const val RAW_KEY_SIZE = 32

private fun rawKeyPair(algorithm: String): KeyPairBytes {
    try {
        val kp = KeyPairGenerator.getInstance(algorithm).generateKeyPair()
        val priv = kp.private.encoded
        val pub = kp.public.encoded
        try {
            if (priv.size < RAW_KEY_SIZE || pub.size < RAW_KEY_SIZE) {
                throw CryptoException.ProviderFailure("Unexpected $algorithm key encoding")
            }
            return KeyPairBytes(
                SecretBytes.adopt(priv.copyOfRange(priv.size - RAW_KEY_SIZE, priv.size)),
                PublicKeyBytes(pub.copyOfRange(pub.size - RAW_KEY_SIZE, pub.size)),
            )
        } finally {
            priv.fill(0)
        }
    } catch (e: GeneralSecurityException) {
        throw CryptoException.ProviderFailure(cause = e)
    }
}

public class JcaX25519KeyAgreement : KeyAgreement {
    override fun generateKeyPair(): KeyPairBytes = rawKeyPair("X25519")

    override fun agree(privateKey: SecretBytes, peerPublicKey: PublicKeyBytes): SecretBytes {
        val pkcs8 = privateKey.withBytes { Bytes.concat(X25519_PKCS8_PREFIX, it) }
        try {
            val kf = KeyFactory.getInstance("X25519")
            val priv = kf.generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            val pub = kf.generatePublic(X509EncodedKeySpec(Bytes.concat(X25519_SPKI_PREFIX, peerPublicKey.copyBytes())))
            val ka = JceKeyAgreement.getInstance("X25519")
            ka.init(priv)
            ka.doPhase(pub, true)
            val secret = ka.generateSecret()
            if (ConstantTime.isAllZero(secret)) {
                secret.fill(0)
                throw CryptoException.InvalidPublicKey("Low-order point rejected")
            }
            return SecretBytes.adopt(secret)
        } catch (e: InvalidKeyException) {
            throw CryptoException.InvalidPublicKey(cause = e)
        } catch (e: InvalidKeySpecException) {
            throw CryptoException.InvalidPublicKey(cause = e)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        } finally {
            pkcs8.fill(0)
        }
    }
}

public class JcaEd25519Signer : Signer {
    override fun generateKeyPair(): KeyPairBytes = rawKeyPair("Ed25519")

    override fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray {
        val pkcs8 = privateKey.withBytes { Bytes.concat(ED25519_PKCS8_PREFIX, it) }
        val payload = domain.signingPayload(message)
        try {
            val key = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(key)
            sig.update(payload)
            return sig.sign()
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        } finally {
            pkcs8.fill(0)
        }
    }
}

public class JcaEd25519Verifier : SignatureVerifier {
    override fun verify(
        publicKey: PublicKeyBytes,
        message: ByteArray,
        signature: ByteArray,
        domain: DomainContext,
    ): Boolean {
        if (signature.size != SIGNATURE_SIZE) return false
        val key = try {
            KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(Bytes.concat(ED25519_SPKI_PREFIX, publicKey.copyBytes())))
        } catch (e: GeneralSecurityException) {
            throw CryptoException.InvalidPublicKey(cause = e)
        }
        return try {
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(key)
            sig.update(domain.signingPayload(message))
            sig.verify(signature)
        } catch (e: GeneralSecurityException) {
            false
        }
    }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64
    }
}

public class JcaHmacSha256 : HmacSha256 {
    override fun mac(key: ByteArray, data: ByteArray): ByteArray {
        try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }
}

public class JcaSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}

public enum class AeadKind(internal val transformation: String, internal val keyAlgorithm: String, internal val suiteId: Int) {
    AES_256_GCM("AES/GCM/NoPadding", "AES", 1),
    CHACHA20_POLY1305("ChaCha20-Poly1305", "ChaCha20", 2),
}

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

public class JcaSecureRandomSource(private val random: SecureRandom = SecureRandom()) : SecureRandomSource {
    override fun nextBytes(length: Int): ByteArray {
        require(length >= 0)
        return ByteArray(length).also(random::nextBytes)
    }

    override fun fillBytes(target: ByteArray, offset: Int, length: Int) {
        require(offset >= 0 && length >= 0 && offset + length <= target.size) { "range out of bounds" }
        val tmp = nextBytes(length)
        tmp.copyInto(target, offset)
        tmp.fill(0)
    }
}

public object JvmCryptoSuite {
    public fun create(aead: AeadKind = AeadKind.AES_256_GCM): CryptoSuite =
        CryptoSuite(
            suiteId = aead.suiteId,
            keyAgreement = JcaX25519KeyAgreement(),
            signer = JcaEd25519Signer(),
            verifier = JcaEd25519Verifier(),
            kdf = HkdfSha256(JcaHmacSha256()),
            sha512 = JcaSha512(),
            aead = JcaAeadCipher(aead),
            random = JcaSecureRandomSource(),
        )
}
