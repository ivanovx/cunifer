package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SignatureVerifier
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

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
