package dev.starken.e2ee.crypto

/** X25519. Имплементациите ТРЯБВА да отхвърлят нулев/нискоредов резултат с [CryptoException.InvalidPublicKey]. */
public interface KeyAgreement {
    public fun generateKeyPair(): KeyPairBytes

    public fun agree(privateKey: SecretBytes, peerPublicKey: PublicKeyBytes): SecretBytes
}

/** Ed25519 подпис, винаги върху [DomainContext.signingPayload]. */
public interface Signer {
    public fun generateKeyPair(): KeyPairBytes

    public fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray
}

public interface SignatureVerifier {
    /** `false` при невалиден подпис/дължина; [CryptoException.InvalidPublicKey] при неприемлив публичен ключ. */
    public fun verify(
        publicKey: PublicKeyBytes,
        message: ByteArray,
        signature: ByteArray,
        domain: DomainContext,
    ): Boolean
}

public interface KeyDerivationFunction {
    public fun derive(ikm: SecretBytes, domain: DomainContext, outputLength: Int): SecretBytes
}

/** AEAD с 96-битов nonce. Nonce НИКОГА не се преизползва под същия ключ. */
public interface AeadCipher {
    /** Връща ciphertext || tag. */
    public fun encrypt(key: SecretBytes, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray

    /** @throws CryptoException.AeadAuthenticationFailed преди да върне какъвто и да е plaintext. */
    public fun decrypt(key: SecretBytes, nonce: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray

    public companion object {
        public const val KEY_SIZE: Int = 32
        public const val NONCE_SIZE: Int = 12
        public const val TAG_SIZE: Int = 16
    }
}

public interface SecureRandomSource {
    public fun nextBytes(length: Int): ByteArray

    public fun fillBytes(target: ByteArray, offset: Int, length: Int)
}

public interface HmacSha256 {
    public fun mac(key: ByteArray, data: ByteArray): ByteArray
}

/** SHA-512 (fingerprints, safety numbers — съвместимо със Signal). Не се ползва като KDF или MAC. */
public interface Sha512 {
    public fun digest(data: ByteArray): ByteArray
}

/**
 * Пълен набор примитиви. [suiteId] се обвързва в AAD/подписите, за да не може пакет да бъде
 * интерпретиран под друг cipher suite (1 = X25519/Ed25519/HKDF-SHA256/AES-256-GCM,
 * 2 = същото с ChaCha20-Poly1305).
 */
public class CryptoSuite(
    public val suiteId: Int,
    public val keyAgreement: KeyAgreement,
    public val signer: Signer,
    public val verifier: SignatureVerifier,
    public val kdf: KeyDerivationFunction,
    public val sha512: Sha512,
    public val aead: AeadCipher,
    public val random: SecureRandomSource,
)
