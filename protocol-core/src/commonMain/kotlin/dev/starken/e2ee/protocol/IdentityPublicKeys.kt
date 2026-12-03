package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes

/**
 * Публичната идентичност на ПОТРЕБИТЕЛЯ (обща за всичките му устройства): [signingKey] (Ed25519) подписва
 * prekeys, [dhKey] (X25519) участва в X3DH и в safety number-а.
 */
public class IdentityPublicKeys(
    public val signingKey: PublicKeyBytes,
    public val dhKey: PublicKeyBytes,
) {
    override fun equals(other: Any?): Boolean =
        other is IdentityPublicKeys && signingKey == other.signingKey && dhKey == other.dhKey

    override fun hashCode(): Int = 31 * signingKey.hashCode() + dhKey.hashCode()

    override fun toString(): String = "IdentityPublicKeys(signing=$signingKey, dh=$dhKey)"
}
