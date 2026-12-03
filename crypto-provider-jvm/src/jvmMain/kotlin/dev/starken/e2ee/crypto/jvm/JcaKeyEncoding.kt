package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator

/*
 * JCA may copy key material into internal objects that cannot be reliably wiped. Our buffers are wiped after use;
 * native providers can avoid this platform limitation.
 */
internal val X25519_PKCS8_PREFIX = "302e020100300506032b656e04220420".hexToByteArray()
internal val X25519_SPKI_PREFIX = "302a300506032b656e032100".hexToByteArray()
internal val ED25519_PKCS8_PREFIX = "302e020100300506032b657004220420".hexToByteArray()
internal val ED25519_SPKI_PREFIX = "302a300506032b6570032100".hexToByteArray()
private const val RAW_KEY_SIZE = 32

internal fun rawKeyPair(algorithm: String): KeyPairBytes {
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
