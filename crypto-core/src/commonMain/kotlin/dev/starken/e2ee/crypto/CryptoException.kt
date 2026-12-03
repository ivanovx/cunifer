package dev.starken.e2ee.crypto

/** Грешки на примитивите. Съобщенията никога не съдържат ключове, nonce-ове или payload. */
public sealed class CryptoException(message: String, cause: Throwable? = null) : Exception(message, cause) {
    public class InvalidPublicKey(
        message: String = "Invalid or low-order public key",
        cause: Throwable? = null,
    ) : CryptoException(message, cause)

    public class InvalidPrivateKey(
        message: String = "Invalid private key",
        cause: Throwable? = null,
    ) : CryptoException(message, cause)

    public class InvalidCiphertext(
        message: String = "Invalid ciphertext",
        cause: Throwable? = null,
    ) : CryptoException(message, cause)

    public class AeadAuthenticationFailed(
        message: String = "AEAD authentication failed",
        cause: Throwable? = null,
    ) : CryptoException(message, cause)

    public class ProviderFailure(
        message: String = "Cryptographic provider failure",
        cause: Throwable? = null,
    ) : CryptoException(message, cause)
}
