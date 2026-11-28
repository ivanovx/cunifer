package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.ProtocolError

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

/**
 * AEAD защита с главен ключ. За всеки blob се теглят нова случайна сол (16 байта) и от нея през HKDF се извеждат
 * отделен ключ и nonce — така няма преизползване на nonce и няма ограничение за броя записи под един главен ключ.
 *
 * ```
 * sealed = version u8 (=1) | salt[16] | AEAD(plaintext, aad = "starken-e2ee/storage" || lp(context))
 * ```
 * Ограничение: защитата не засича връщане на ЦЯЛА база към по-стар валиден snapshot (rollback на цялото състояние).
 */
public class AeadAtRestProtector(
    private val suite: CryptoSuite,
    masterKey: SecretBytes,
) : AtRestProtector, AutoCloseable {
    private val master: SecretBytes = masterKey.copy()

    init {
        require(master.size == AeadCipher.KEY_SIZE) { "master key must be ${AeadCipher.KEY_SIZE} bytes" }
    }

    override fun seal(plaintext: ByteArray, context: String): ByteArray {
        val salt = suite.random.nextBytes(SALT_SIZE)
        val material = deriveMaterial(salt)
        try {
            val ciphertext = suite.aead.encrypt(material.first, material.second, plaintext, aad(context))
            return Bytes.concat(byteArrayOf(VERSION.toByte()), salt, ciphertext)
        } finally {
            material.first.wipe()
            material.second.fill(0)
        }
    }

    override fun open(sealed: ByteArray, context: String): ByteArray {
        if (sealed.size < 1 + SALT_SIZE + AeadCipher.TAG_SIZE || sealed[0].toInt() != VERSION) {
            throw ProtocolError.StorageError()
        }
        val salt = sealed.copyOfRange(1, 1 + SALT_SIZE)
        val ciphertext = sealed.copyOfRange(1 + SALT_SIZE, sealed.size)
        val material = deriveMaterial(salt)
        try {
            return suite.aead.decrypt(material.first, material.second, ciphertext, aad(context))
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.StorageError(e)
        } finally {
            material.first.wipe()
            material.second.fill(0)
        }
    }

    override fun close(): Unit = master.wipe()

    private fun deriveMaterial(salt: ByteArray): Pair<SecretBytes, ByteArray> {
        val domain = DomainContext(ProtocolVersion.V1, DomainPurposes.STORAGE, byteArrayOf(suite.suiteId.toByte()), salt)
        val out = suite.kdf.derive(master, domain, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE)
        try {
            return out.withBytes {
                Pair(
                    SecretBytes.adopt(it.copyOfRange(0, AeadCipher.KEY_SIZE)),
                    it.copyOfRange(AeadCipher.KEY_SIZE, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE),
                )
            }
        } finally {
            out.wipe()
        }
    }

    private fun aad(context: String): ByteArray {
        val ctx = context.encodeToByteArray()
        return Bytes.concat(MAGIC, Bytes.u32be(ctx.size), ctx)
    }

    public companion object {
        private const val VERSION = 1
        private const val SALT_SIZE = 16
        private val MAGIC: ByteArray = "starken-e2ee/storage".encodeToByteArray()

        public fun generateMasterKey(suite: CryptoSuite): SecretBytes =
            SecretBytes.adopt(suite.random.nextBytes(AeadCipher.KEY_SIZE))
    }
}

/** НЕ ШИФРОВА. Само за тестове и разработка — ключовете остават в чист вид в сториджа. */
public object InsecurePlaintextProtector : AtRestProtector {
    override fun seal(plaintext: ByteArray, context: String): ByteArray = plaintext.copyOf()

    override fun open(sealed: ByteArray, context: String): ByteArray = sealed.copyOf()
}
