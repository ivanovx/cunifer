package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes

/**
 * Публичен prekey bundle за асинхронен X3DH.
 *
 * Подписът на signed prekey-а от Ed25519 идентичния ключ покрива адреса, registrationId, DH идентичния ключ
 * и signed prekey-а (с id и timestamp). Във V1 класическият one-time prekey не е подписан; във V2 еднократният
 * ML-KEM ключ има отделен identity подпис, вързан към адреса, registrationId и идентичността.
 *
 * Wire layout (v1, big-endian):
 * ```
 * version u8 | suiteId u8 | address | registrationId u32 | identitySigningKey[32] | identityDhKey[32]
 * signedPreKeyId u32 | signedPreKey[32] | timestampMillis u64 | signature[64]
 * hasOneTimePreKey u8 (0|1) [ | oneTimePreKeyId u32 | oneTimePreKey[32] ]
 * [ V2: oneTimeMlKemPreKeyId u32 | oneTimeMlKemPreKey[1184] | oneTimeMlKemSignature[64] ]
 * ```
 */
public class PreKeyBundle(
    public val version: Int,
    public val suiteId: Int,
    public val address: PeerAddress,
    public val registrationId: Int,
    public val identitySigningKey: PublicKeyBytes,
    public val identityDhKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val signedPreKey: PublicKeyBytes,
    public val signedPreKeyTimestampMillis: Long,
    signedPreKeySignature: ByteArray,
    public val oneTimePreKeyId: Int? = null,
    public val oneTimePreKey: PublicKeyBytes? = null,
    public val oneTimeMlKemPreKeyId: Int? = null,
    public val oneTimeMlKemPreKey: MlKem768PublicKey? = null,
    oneTimeMlKemPreKeySignature: ByteArray? = null,
) {
    private val signatureBytes: ByteArray = signedPreKeySignature.copyOf()
    private val mlKemSignatureBytes: ByteArray? = oneTimeMlKemPreKeySignature?.copyOf()

    init {
        require(version in ProtocolVersion.V1..ProtocolVersion.V2) { "unsupported prekey bundle version" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(registrationId >= 0) { "registrationId must be non-negative" }
        require(signedPreKeyId >= 0) { "signedPreKeyId must be non-negative" }
        require(signedPreKeyTimestampMillis >= 0) { "timestamp must be non-negative" }
        require(signatureBytes.size == SIGNATURE_SIZE) { "signature must be $SIGNATURE_SIZE bytes" }
        require((oneTimePreKeyId == null) == (oneTimePreKey == null)) { "one-time prekey id and key go together" }
        require(oneTimePreKeyId == null || oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        require((oneTimeMlKemPreKeyId == null) == (oneTimeMlKemPreKey == null)) { "one-time ML-KEM prekey id and key go together" }
        require((oneTimeMlKemPreKeyId == null) == (mlKemSignatureBytes == null)) { "one-time ML-KEM prekey and signature go together" }
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) { "oneTimeMlKemPreKeyId must be non-negative" }
        require(mlKemSignatureBytes == null || mlKemSignatureBytes.size == SIGNATURE_SIZE) {
            "ML-KEM prekey signature must be $SIGNATURE_SIZE bytes"
        }
        require(
            (version == ProtocolVersion.V2) == (oneTimeMlKemPreKeyId != null),
        ) { "version 2 bundles require exactly one signed one-time ML-KEM prekey" }
    }

    public val signedPreKeySignature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemPreKeySignature: ByteArray?
        get() = mlKemSignatureBytes?.copyOf()

    /** Каноничното съобщение, което е подписано. */
    public fun signedPayload(): ByteArray =
        signedPayload(
            address, registrationId, identitySigningKey, identityDhKey,
            signedPreKeyId, signedPreKey, signedPreKeyTimestampMillis,
        )

    public fun oneTimeMlKemSignedPayload(): ByteArray {
        val id = checkNotNull(oneTimeMlKemPreKeyId)
        val key = checkNotNull(oneTimeMlKemPreKey)
        return oneTimeMlKemSignedPayload(address, registrationId, identitySigningKey, identityDhKey, id, key)
    }

    public fun encode(): ByteArray {
        val w = BinaryWriter(256)
        w.u8(version)
        w.u8(suiteId)
        w.peerAddress(address)
        w.u32(registrationId.toLong())
        w.bytes(identitySigningKey.copyBytes())
        w.bytes(identityDhKey.copyBytes())
        w.u32(signedPreKeyId.toLong())
        w.bytes(signedPreKey.copyBytes())
        w.u64(signedPreKeyTimestampMillis)
        w.bytes(signatureBytes)
        if (oneTimePreKeyId != null && oneTimePreKey != null) {
            w.u8(1)
            w.u32(oneTimePreKeyId.toLong())
            w.bytes(oneTimePreKey.copyBytes())
        } else {
            w.u8(0)
        }
        if (version == ProtocolVersion.V2) {
            w.u32(checkNotNull(oneTimeMlKemPreKeyId).toLong())
            w.bytes(checkNotNull(oneTimeMlKemPreKey).copyBytes())
            w.bytes(checkNotNull(mlKemSignatureBytes))
        }
        return w.toByteArray()
    }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64
        public const val MAX_ENCODED_BYTES: Int = 4096

        /** Домейнът на подписа: версия, предназначение и suite (против cross-suite повторна употреба). */
        public fun signingDomain(version: Int, suiteId: Int): DomainContext =
            DomainContext(version, DomainPurposes.SIGNED_PREKEY, byteArrayOf(suiteId.toByte()))

        public fun oneTimeMlKemSigningDomain(suiteId: Int): DomainContext =
            DomainContext(
                ProtocolVersion.V2,
                DomainPurposes.SIGNED_ML_KEM_PREKEY,
                byteArrayOf(suiteId.toByte()),
            )

        public fun oneTimeMlKemSignedPayload(
            address: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            keyId: Int,
            key: MlKem768PublicKey,
        ): ByteArray {
            val w = BinaryWriter(128 + MlKem768PublicKey.PUBLIC_KEY_SIZE)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.u32(keyId.toLong())
            w.bytes(key.copyBytes())
            return w.toByteArray()
        }

        public fun signedPayload(
            address: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            signedPreKeyId: Int,
            signedPreKey: PublicKeyBytes,
            timestampMillis: Long,
        ): ByteArray {
            val w = BinaryWriter(192)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.u32(signedPreKeyId.toLong())
            w.bytes(signedPreKey.copyBytes())
            w.u64(timestampMillis)
            return w.toByteArray()
        }

        /** Строго парсване на недоверен bundle (размер, дължини, флаг 0|1, без trailing байтове). */
        public fun decode(bytes: ByteArray): PreKeyBundle {
            if (bytes.size > MAX_ENCODED_BYTES) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version !in ProtocolVersion.V1..ProtocolVersion.V2) throw ProtocolError.UnsupportedVersion(version)
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            val address = r.peerAddress()
            val registrationId = r.nonNegativeInt()
            val identitySigningKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val identityDhKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val signedPreKeyId = r.nonNegativeInt()
            val signedPreKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val timestamp = r.u64()
            val signature = r.bytes(SIGNATURE_SIZE)
            var otpId: Int? = null
            var otp: PublicKeyBytes? = null
            when (r.u8()) {
                0 -> Unit
                1 -> {
                    otpId = r.nonNegativeInt()
                    otp = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
                }
                else -> throw ProtocolError.MalformedPacket()
            }
            var mlKemId: Int? = null
            var mlKemKey: MlKem768PublicKey? = null
            var mlKemSignature: ByteArray? = null
            if (version == ProtocolVersion.V2) {
                mlKemId = r.nonNegativeInt()
                mlKemKey = MlKem768PublicKey(r.bytes(MlKem768PublicKey.PUBLIC_KEY_SIZE))
                mlKemSignature = r.bytes(SIGNATURE_SIZE)
            }
            r.requireFullyConsumed()
            return PreKeyBundle(
                version, suiteId, address, registrationId, identitySigningKey, identityDhKey,
                signedPreKeyId, signedPreKey, timestamp, signature, otpId, otp, mlKemId, mlKemKey, mlKemSignature,
            )
        }

        private fun BinaryReader.nonNegativeInt(): Int {
            val v = u32()
            if (v > Int.MAX_VALUE) throw ProtocolError.MalformedPacket()
            return v.toInt()
        }
    }
}
