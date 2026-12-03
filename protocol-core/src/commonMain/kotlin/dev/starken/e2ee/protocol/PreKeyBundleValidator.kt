package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite

/**
 * Валидация на получен bundle от клиента (spec §6.2): [PreKeyBundleVerifier] + trust решение (по ПОТРЕБИТЕЛ: всички
 * устройства на един потребител споделят идентичност). Нищо не се записва и никой one-time prekey не се консумира —
 * запис на идентичността ([IdentityKeyStore.recordIdentity]) прави извикващият след успешен handshake.
 *
 * Подписът се проверява преди trust, за да не се питат стореве за непотвърдени данни.
 */
public class PreKeyBundleValidator(
    suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val policy: BundlePolicy = BundlePolicy(),
) {
    private val verifier = PreKeyBundleVerifier(suite, policy)

    public suspend fun validate(expectedPeer: PeerAddress, bundle: PreKeyBundle, nowMillis: Long): ValidatedPreKeyBundle {
        verifier.verify(expectedPeer, bundle, nowMillis)

        val trust = identities.evaluateTrust(expectedPeer.userId, IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey))
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && policy.identityChangePolicy == IdentityChangePolicy.REJECT) {
            throw ProtocolError.UntrustedIdentity()
        }
        return ValidatedPreKeyBundle(bundle, trust)
    }
}
