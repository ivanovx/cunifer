package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.MlKem768
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.MlKem768KeyPair
import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.SecureRandomSource
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

internal class JcaMlKem768(private val random: SecureRandomSource) : MlKem768 {
    override fun generateKeyPair(): MlKem768KeyPair {
        val seed = random.nextBytes(SEED_SIZE)
        val privateParameters = try {
            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed)
        } finally {
            seed.fill(0)
        }
        return try {
            MlKem768KeyPair(
                MlKem768PublicKey(privateParameters.publicKey),
                SecretBytes.adopt(privateParameters.encoded),
            )
        } finally {
            privateParameters.destroy()
        }
    }

    override fun encapsulate(publicKey: MlKem768PublicKey): MlKem768Encapsulation {
        val publicParameters = try {
            MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, publicKey.copyBytes())
        } catch (e: IllegalArgumentException) {
            throw CryptoException.InvalidPublicKey(cause = e)
        }
        val coins = random.nextBytes(COINS_SIZE)
        val encapsulated = try {
            MLKEMGenerator.internalGenerateEncapsulated(publicParameters, coins)
        } finally {
            coins.fill(0)
        }
        return try {
            MlKem768Encapsulation(encapsulated.encapsulation, SecretBytes.adopt(encapsulated.secret))
        } finally {
            encapsulated.destroy()
        }
    }

    override fun decapsulate(ciphertext: ByteArray, privateKey: SecretBytes): SecretBytes {
        if (ciphertext.size != MlKem768Encapsulation.CIPHERTEXT_SIZE) {
            throw CryptoException.InvalidCiphertext()
        }
        if (privateKey.size != MlKem768KeyPair.PRIVATE_KEY_SIZE) {
            throw CryptoException.InvalidPrivateKey()
        }

        val encodedPrivateKey = privateKey.copyBytes()
        val privateParameters = try {
            MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, encodedPrivateKey)
        } catch (e: IllegalArgumentException) {
            encodedPrivateKey.fill(0)
            throw CryptoException.InvalidPrivateKey(cause = e)
        }
        return try {
            SecretBytes.adopt(MLKEMExtractor(privateParameters).extractSecret(ciphertext.copyOf()))
        } finally {
            privateParameters.destroy()
            encodedPrivateKey.fill(0)
        }
    }

    private companion object {
        const val SEED_SIZE = 64
        const val COINS_SIZE = 32
    }
}
