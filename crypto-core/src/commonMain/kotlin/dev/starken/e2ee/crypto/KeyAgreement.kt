package dev.starken.e2ee.crypto

/** X25519. Имплементациите ТРЯБВА да отхвърлят нулев/нискоредов резултат с [CryptoException.InvalidPublicKey]. */
public interface KeyAgreement {
    public fun generateKeyPair(): KeyPairBytes

    public fun agree(privateKey: SecretBytes, peerPublicKey: PublicKeyBytes): SecretBytes
}
