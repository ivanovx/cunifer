package dev.starken.e2ee.crypto

public interface SignatureVerifier {
    /** `false` при невалиден подпис/дължина; [CryptoException.InvalidPublicKey] при неприемлив публичен ключ. */
    public fun verify(
        publicKey: PublicKeyBytes,
        message: ByteArray,
        signature: ByteArray,
        domain: DomainContext,
    ): Boolean
}
