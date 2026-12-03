package dev.starken.e2ee.protocol.storage

/**
 * Защита на данните в покой. Библиотеката не знае откъде идва главният ключ (Android Keystore, iOS Keychain,
 * парола през KDF, HSM...) — приложението го дава. [context] вързва blob-а към мястото му (таблица|ключ),
 * така че записи не могат да се разменят между редове.
 */
public interface AtRestProtector {
    public fun seal(plaintext: ByteArray, context: String): ByteArray

    /** @throws ProtocolError.StorageError при грешен ключ, повреда, подмяна или друг контекст. */
    public fun open(sealed: ByteArray, context: String): ByteArray
}
