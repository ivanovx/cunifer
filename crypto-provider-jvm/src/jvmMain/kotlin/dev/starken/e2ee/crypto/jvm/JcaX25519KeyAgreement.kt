package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.KeyAgreement
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.spec.InvalidKeySpecException
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement as JceKeyAgreement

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
