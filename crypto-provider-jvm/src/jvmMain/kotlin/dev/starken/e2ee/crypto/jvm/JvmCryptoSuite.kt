package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.HkdfSha256

public object JvmCryptoSuite {
    public fun create(aead: AeadKind = AeadKind.AES_256_GCM): CryptoSuite =
        CryptoSuite(
            suiteId = aead.suiteId,
            keyAgreement = JcaX25519KeyAgreement(),
            signer = JcaEd25519Signer(),
            verifier = JcaEd25519Verifier(),
            kdf = HkdfSha256(JcaHmacSha256()),
            sha512 = JcaSha512(),
            aead = JcaAeadCipher(aead),
            random = JcaSecureRandomSource(),
        )
}
