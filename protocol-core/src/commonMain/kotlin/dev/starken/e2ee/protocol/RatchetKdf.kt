package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.KeyDerivationFunction
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.SecretBytes

/** Ключ + nonce за ЕДНО съобщение. Nonce е детерминиран от еднократния message key, затова е уникален. */
public class MessageKeyMaterial(public val aeadKey: SecretBytes, public val nonce: ByteArray) : AutoCloseable {
    override fun close() {
        aeadKey.wipe()
        nonce.fill(0)
    }
}

/** Всички KDF стъпки на Double Ratchet, с отделен domain label за всяка. */
public class RatchetKdf(
    private val kdf: KeyDerivationFunction,
    private val protocolVersion: Int = ProtocolVersion.V1,
) {
    public class RootStep(public val rootKey: SecretBytes, public val chainKey: SecretBytes) : AutoCloseable {
        override fun close() {
            rootKey.wipe()
            chainKey.wipe()
        }
    }

    public class ChainStep(public val nextChainKey: SecretBytes, public val messageSeed: SecretBytes) : AutoCloseable {
        override fun close() {
            nextChainKey.wipe()
            messageSeed.wipe()
        }
    }

    /** (RK, DH изход) -> (RK', CK). */
    public fun rootStep(rootKey: SecretBytes, dhOutput: SecretBytes): RootStep {
        val domain = DomainContext(protocolVersion, DomainPurposes.RATCHET_ROOT, salt = rootKey.copyBytes())
        try {
            val (a, b) = splitInHalf(kdf.derive(dhOutput, domain, 2 * KEY_LEN))
            return RootStep(a, b)
        } finally {
            domain.wipe()
        }
    }

    /** CK -> (CK', message seed). */
    public fun chainStep(chainKey: SecretBytes): ChainStep {
        val (next, seed) = splitInHalf(kdf.derive(chainKey, DomainContext(protocolVersion, DomainPurposes.RATCHET_CHAIN), 2 * KEY_LEN))
        return ChainStep(next, seed)
    }

    /** message seed -> (AEAD ключ, nonce). */
    public fun expandMessageKey(seed: SecretBytes): MessageKeyMaterial {
        val out = kdf.derive(
            seed,
            DomainContext(protocolVersion, DomainPurposes.MESSAGE_KEY),
            AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE,
        )
        try {
            return out.withBytes {
                MessageKeyMaterial(
                    SecretBytes.adopt(it.copyOfRange(0, AeadCipher.KEY_SIZE)),
                    it.copyOfRange(AeadCipher.KEY_SIZE, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE),
                )
            }
        } finally {
            out.wipe()
        }
    }

    private fun splitInHalf(out: SecretBytes): Pair<SecretBytes, SecretBytes> =
        try {
            out.withBytes {
                Pair(
                    SecretBytes.adopt(it.copyOfRange(0, KEY_LEN)),
                    SecretBytes.adopt(it.copyOfRange(KEY_LEN, 2 * KEY_LEN)),
                )
            }
        } finally {
            out.wipe()
        }

    private companion object {
        const val KEY_LEN = 32
    }
}
