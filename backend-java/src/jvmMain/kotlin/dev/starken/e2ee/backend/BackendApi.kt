package dev.starken.e2ee.backend

import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.AeadKind
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.protocol.BundlePolicy
import dev.starken.e2ee.protocol.InboundPacket
import dev.starken.e2ee.protocol.LinkingRequest
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PreKeyBundle
import dev.starken.e2ee.protocol.PreKeyBundleVerifier
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.ProvisioningEnvelope

/*
 * Java-приятен API за BACKEND. Сървърът НЕ държи ключове и НЕ дешифрира: ползва библиотеката само за да отхвърля
 * невалидни данни и да сглобява bundles. Всичко е блокиращо и без корутини; състоянието е само по заявка (thread-safe).
 * Грешките са подтипове на [ProtocolError] (проверени изключения в Java).
 *
 * Пример (Java):
 *   BundleVerifier verifier = new BundleVerifier();                        // suite 1 и 2
 *   VerifiedBundle v = verifier.verifyUpload(bytes, userId, deviceId, System.currentTimeMillis(), pinnedSigning, pinnedDh);
 *   byte[] forFetcher = BundleAssembler.withOneTimePreKey(storedBundle, otpId, otpPublicKey);
 *   PacketInfo info = PacketInspector.inspect(payload);
 */

internal object Suites {
    private val cache = HashMap<Int, CryptoSuite>()

    @Synchronized
    fun forId(suiteId: Int): CryptoSuite =
        cache.getOrPut(suiteId) {
            when (suiteId) {
                1 -> JvmCryptoSuite.create(AeadKind.AES_256_GCM)
                2 -> JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
                else -> throw IllegalArgumentException("unsupported suite id")
            }
        }
}

/** Резултат от успешна проверка на bundle — само публични данни. */
public class VerifiedBundle internal constructor(
    public val userId: String,
    public val deviceId: Int,
    public val registrationId: Int,
    private val signingKey: ByteArray,
    private val dhKey: ByteArray,
    public val signedPreKeyId: Int,
    public val signedPreKeyTimestampMillis: Long,
    public val oneTimePreKeyId: Int?,
) {
    public val identitySigningKey: ByteArray get() = signingKey.copyOf()

    public val identityDhKey: ByteArray get() = dhKey.copyOf()
}

/**
 * Проверка на качени bundles: структура, версия, разрешен suite, адрес = автентикираният потребител/устройство,
 * възраст, валидност на ключовете и подпис. По желание сверява с ЗАКАЧЕНАТА идентичност на акаунта
 * ([ProtocolError.UntrustedIdentity] при разлика) — така открадната сесия не може да качи bundle с чужд идентичен ключ.
 */
public class BundleVerifier
    @JvmOverloads
    constructor(
        allowedSuiteIds: Collection<Int> = listOf(1, 2),
        maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
        maxClockSkewMillis: Long = 5L * 60 * 1000,
    ) {
        private val verifiers: Map<Int, PreKeyBundleVerifier>

        init {
            require(allowedSuiteIds.isNotEmpty()) { "at least one suite must be allowed" }
            val policy = BundlePolicy(maxSignedPreKeyAgeMillis, maxClockSkewMillis)
            verifiers = allowedSuiteIds.associateWith { PreKeyBundleVerifier(Suites.forId(it), policy) }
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
            )
        }
    }

/**
 * Сглобява bundle за изтегляне: към съхранения bundle (без one-time prekey) добавя един one-time prekey. Подписът не се
 * променя, защото one-time prekey-ят не е подписан (както в X3DH). Ключът се проверява (дължина, не е нискоредов).
 */
public object BundleAssembler {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun withOneTimePreKey(bundleBytes: ByteArray, oneTimePreKeyId: Int, oneTimePreKey: ByteArray): ByteArray {
        require(oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        val bundle = PreKeyBundle.decode(bundleBytes)
        require(bundle.oneTimePreKey == null) { "bundle already carries a one-time prekey" }
        if (oneTimePreKey.size != PublicKeyBytes.SIZE) throw ProtocolError.MalformedPacket()
        val key = PublicKeyBytes(oneTimePreKey)
        PreKeyBundleVerifier(Suites.forId(bundle.suiteId)).verifyDhPublicKey(key)
        return PreKeyBundle(
            version = bundle.version,
            suiteId = bundle.suiteId,
            address = bundle.address,
            registrationId = bundle.registrationId,
            identitySigningKey = bundle.identitySigningKey,
            identityDhKey = bundle.identityDhKey,
            signedPreKeyId = bundle.signedPreKeyId,
            signedPreKey = bundle.signedPreKey,
            signedPreKeyTimestampMillis = bundle.signedPreKeyTimestampMillis,
            signedPreKeySignature = bundle.signedPreKeySignature,
            oneTimePreKeyId = oneTimePreKeyId,
            oneTimePreKey = key,
        ).encode()
    }
}

public enum class PacketKind { MESSAGE, PREKEY_MESSAGE }

/** Само метаданни от пакета, които сървърът така или иначе вижда; никакво съдържание. */
public class PacketInfo internal constructor(
    public val kind: PacketKind,
    public val version: Int,
    public val suiteId: Int,
    public val sizeBytes: Int,
    /** Само за [PacketKind.PREKEY_MESSAGE]. */
    public val senderUserId: String?,
    public val senderDeviceId: Int?,
)

/** Структурна проверка на пакет преди съхранение/препращане (отхвърля боклук и прекалено големи пакети). */
public object PacketInspector {
    @JvmStatic
    @JvmOverloads
    @Throws(ProtocolError::class)
    public fun inspect(packet: ByteArray, maxPacketBytes: Int = ProtocolLimits.DEFAULT.maxPacketBytes): PacketInfo {
        val limits = ProtocolLimits(maxPacketBytes = maxPacketBytes)
        return when (val inbound = InboundPacket.decode(packet, limits)) {
            is InboundPacket.Message ->
                PacketInfo(PacketKind.MESSAGE, inbound.packet.version, inbound.packet.suiteId, packet.size, null, null)
            is InboundPacket.PreKey ->
                PacketInfo(
                    PacketKind.PREKEY_MESSAGE,
                    inbound.message.version,
                    inbound.message.suiteId,
                    packet.size,
                    inbound.message.sender.userId,
                    inbound.message.sender.deviceId,
                )
        }
    }
}

/** Структурна проверка на съобщенията за свързване на устройство, които сървърът само препраща. */
public object LinkingValidator {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkLinkingRequest(bytes: ByteArray) {
        LinkingRequest.decode(bytes)
    }

    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkProvisioningEnvelope(bytes: ByteArray) {
        ProvisioningEnvelope.decode(bytes)
    }
}
