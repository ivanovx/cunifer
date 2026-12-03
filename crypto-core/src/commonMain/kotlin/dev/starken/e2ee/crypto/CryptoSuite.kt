package dev.starken.e2ee.crypto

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
    public val mlKem768: MlKem768? = null,
)
