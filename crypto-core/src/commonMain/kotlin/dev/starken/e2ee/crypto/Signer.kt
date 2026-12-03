package dev.starken.e2ee.crypto

/** Ed25519 подпис, винаги върху [DomainContext.signingPayload]. */
public interface Signer {
    public fun generateKeyPair(): KeyPairBytes

    public fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray
}
