package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.protocol.BundlePolicy
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyUpload
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyBundleVerifier
import dev.starken.e2ee.protocol.ProtocolError

/**
 * Проверка на качени bundles: структура, версия, разрешен suite, адрес = автентикираният потребител/устройство,
 * възраст, валидност на ключовете и подпис. По желание сверява със закачената идентичност на акаунта.
 */
public class BundleVerifier
    @JvmOverloads
    constructor(
        allowedSuiteIds: Collection<Int> = listOf(1, 2),
        maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
        maxClockSkewMillis: Long = 5L * 60 * 1000,
    ) {
        private val suites = allowedSuiteIds.associateWith { Suites.forId(it) }
        private val verifiers: Map<Int, PreKeyBundleVerifier>

        init {
            require(allowedSuiteIds.isNotEmpty()) { "at least one suite must be allowed" }
            val policy = BundlePolicy(maxSignedPreKeyAgeMillis, maxClockSkewMillis)
            verifiers = suites.mapValues { (_, suite) -> PreKeyBundleVerifier(suite, policy) }
        }

        @JvmOverloads
        @Throws(ProtocolError::class)
        public fun verifyUpload(
            bundleBytes: ByteArray,
            authenticatedUserId: String,
            authenticatedDeviceId: Int,
            nowMillis: Long,
            pinnedIdentitySigningKey: ByteArray? = null,
            pinnedIdentityDhKey: ByteArray? = null,
        ): VerifiedBundle {
            val bundle = PreKeyBundle.decode(bundleBytes)
            val verifier = verifiers[bundle.suiteId] ?: throw ProtocolError.HandshakeFailed()
            verifier.verify(PeerAddress(authenticatedUserId, authenticatedDeviceId), bundle, nowMillis)

            if (pinnedIdentitySigningKey != null &&
                !ConstantTime.contentEquals(pinnedIdentitySigningKey, bundle.identitySigningKey.copyBytes())
            ) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (pinnedIdentityDhKey != null &&
                !ConstantTime.contentEquals(pinnedIdentityDhKey, bundle.identityDhKey.copyBytes())
            ) {
                throw ProtocolError.UntrustedIdentity()
            }
            return VerifiedBundle(
                userId = bundle.address.userId,
                deviceId = bundle.address.deviceId,
                registrationId = bundle.registrationId,
                signingKey = bundle.identitySigningKey.copyBytes(),
                dhKey = bundle.identityDhKey.copyBytes(),
                signedPreKeyId = bundle.signedPreKeyId,
                signedPreKeyTimestampMillis = bundle.signedPreKeyTimestampMillis,
                oneTimePreKeyId = bundle.oneTimePreKeyId,
                oneTimeMlKemPreKeyId = bundle.oneTimeMlKemPreKeyId,
            )
        }

        @Throws(ProtocolError::class)
        public fun verifyOneTimeMlKemPreKeyUpload(
            suiteId: Int,
            authenticatedUserId: String,
            authenticatedDeviceId: Int,
            registrationId: Int,
            identitySigningKey: ByteArray,
            identityDhKey: ByteArray,
            preKey: OneTimeMlKemPreKeyUpload,
        ) {
            require(registrationId >= 0) { "registrationId must be non-negative" }
            val suite = suites[suiteId] ?: throw ProtocolError.HandshakeFailed()
            if (suite.mlKem768 == null) throw ProtocolError.PostQuantumUnavailable()
            val signingKey = try {
                PublicKeyBytes(identitySigningKey)
            } catch (e: IllegalArgumentException) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val dhKey = try {
                PublicKeyBytes(identityDhKey)
            } catch (e: IllegalArgumentException) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            verifiers.getValue(suiteId).verifyDhPublicKey(dhKey)
            val payload = PreKeyBundle.oneTimeMlKemSignedPayload(
                PeerAddress(authenticatedUserId, authenticatedDeviceId),
                registrationId,
                signingKey,
                dhKey,
                preKey.id,
                preKey.publicKey,
            )
            val valid = try {
                suite.verifier.verify(
                    signingKey,
                    payload,
                    preKey.signature,
                    PreKeyBundle.oneTimeMlKemSigningDomain(suiteId),
                )
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            if (!valid) throw ProtocolError.InvalidSignature()
        }
    }
