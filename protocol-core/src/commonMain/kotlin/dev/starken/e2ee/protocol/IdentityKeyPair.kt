package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes

/**
 * Дългосрочна идентичност на потребителя = два ключа (Ed25519 за подписи + X25519 за DH).
 *
 * Един IdentityKeyPair се споделя от устройствата на потребителя; компрометирано устройство разкрива
 * идентичния ключ на акаунта.
 */
public class IdentityKeyPair(
    public val signing: KeyPairBytes,
    public val dh: KeyPairBytes,
) : AutoCloseable {
    public val publicKeys: IdentityPublicKeys get() = IdentityPublicKeys(signing.publicKey, dh.publicKey)

    override fun close() {
        signing.close()
        dh.close()
    }

    public companion object {
        public fun generate(suite: CryptoSuite): IdentityKeyPair =
            IdentityKeyPair(suite.signer.generateKeyPair(), suite.keyAgreement.generateKeyPair())
    }
}
