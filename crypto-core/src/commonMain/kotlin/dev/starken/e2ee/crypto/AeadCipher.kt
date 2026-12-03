package dev.starken.e2ee.crypto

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
