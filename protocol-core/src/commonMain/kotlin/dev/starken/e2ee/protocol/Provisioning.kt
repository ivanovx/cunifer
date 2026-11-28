package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.Bytes
import dev.starken.e2ee.crypto.ConstantTime
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

/*
 * Свързване на ново устройство (provisioning). Потокът:
 *
 *   НОВО устройство                              ОСНОВНО (вече свързано) устройство
 *   ───────────────                              ──────────────────────────────────
 *   start()      -> LinkingRequest  ─ QR/локален канал ─>  authorize(request, identity, ...)
 *                                                          -> ProvisioningEnvelope
 *   accept(envelope) <───────────── (през сървъра, той не може да го чете) ───────
 *   -> ProvisionedIdentity
 *
 * Новото устройство праща ефемерен X25519 ключ. Основното прави свой ефемерен ключ, смята DH и през HKDF
 * (обвързан с linkId и двата публични ключа) извежда ключ+nonce за AEAD, с който шифрова идентичния ключ
 * на потребителя. Сървърът вижда само ciphertext; подслушвач на QR вижда само публичен ключ.
 *
 * ВАЖНО: LinkingRequest трябва да стигне до основното устройство по канал, който нападателят не може да
 * подмени (сканиране от екран/камера отблизо). Подмяна на заявката = нападателят получава идентичността.
 */

/** Заявка от новото устройство (съдържанието на QR кода). Фиксиран размер: 58 байта. */
public class LinkingRequest(
    public val version: Int,
    public val suiteId: Int,
    public val ephemeralKey: PublicKeyBytes,
    linkId: ByteArray,
    public val createdAtMillis: Long,
) {
    private val linkIdBytes: ByteArray = linkId.copyOf()

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(linkIdBytes.size == LINK_ID_SIZE) { "linkId must be $LINK_ID_SIZE bytes" }
        require(createdAtMillis >= 0) { "createdAtMillis must be non-negative" }
    }

    public val linkId: ByteArray get() = linkIdBytes.copyOf()

    /** version u8 | suiteId u8 | ephemeralKey[32] | linkId[16] | createdAtMillis u64 */
    public fun encode(): ByteArray {
        val w = BinaryWriter(ENCODED_SIZE)
        w.u8(version)
        w.u8(suiteId)
        w.bytes(ephemeralKey.copyBytes())
        w.bytes(linkIdBytes)
        w.u64(createdAtMillis)
        return w.toByteArray()
    }

    public companion object {
        public const val LINK_ID_SIZE: Int = 16
        public const val ENCODED_SIZE: Int = 2 + PublicKeyBytes.SIZE + LINK_ID_SIZE + 8

        public fun decode(bytes: ByteArray): LinkingRequest {
            if (bytes.size > ENCODED_SIZE) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            val key = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val linkId = r.bytes(LINK_ID_SIZE)
            val createdAt = r.u64()
            r.requireFullyConsumed()
            return LinkingRequest(version, suiteId, key, linkId, createdAt)
        }
    }
}

/** Отговорът на основното устройство: ефемерен ключ + шифрован идентичен ключ. */
public class ProvisioningEnvelope(
    public val version: Int,
    public val suiteId: Int,
    public val senderEphemeralKey: PublicKeyBytes,
    ciphertext: ByteArray,
) {
    private val ciphertextBytes: ByteArray = ciphertext.copyOf()

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(ciphertextBytes.size >= AeadCipher.TAG_SIZE) { "ciphertext shorter than the AEAD tag" }
    }

    public val ciphertext: ByteArray get() = ciphertextBytes.copyOf()

    /** version u8 | suiteId u8 | senderEphemeralKey[32] | lp(ciphertext) */
    public fun encode(): ByteArray {
        val w = BinaryWriter(2 + PublicKeyBytes.SIZE + 4 + ciphertextBytes.size)
        w.u8(version)
        w.u8(suiteId)
        w.bytes(senderEphemeralKey.copyBytes())
        w.lengthPrefixed(ciphertextBytes)
        return w.toByteArray()
    }

    public companion object {
        public const val MAX_ENCODED_BYTES: Int = 2048

        public fun decode(bytes: ByteArray): ProvisioningEnvelope {
            if (bytes.size > MAX_ENCODED_BYTES) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            val key = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val ciphertext = r.lengthPrefixed(MAX_ENCODED_BYTES)
            r.requireFullyConsumed()
            if (ciphertext.size < AeadCipher.TAG_SIZE) throw ProtocolError.MalformedPacket()
            return ProvisioningEnvelope(version, suiteId, key, ciphertext)
        }
    }
}

/** Резултат за новото устройство: неговият адрес и споделената идентичност на потребителя. */
public class ProvisionedIdentity(
    public val address: PeerAddress,
    public val identity: IdentityKeyPair,
) : AutoCloseable {
    override fun close(): Unit = identity.close()
}

/** Страна на НОВОТО устройство. */
public class DeviceLinkInitiator(private val suite: CryptoSuite) {
    public fun start(nowMillis: Long): LinkingSession {
        val ephemeral = suite.keyAgreement.generateKeyPair()
        val request = LinkingRequest(
            ProtocolVersion.V1, suite.suiteId, ephemeral.publicKey,
            suite.random.nextBytes(LinkingRequest.LINK_ID_SIZE), nowMillis,
        )
        return LinkingSession(suite, ephemeral, request)
    }
}

/** Еднократна сесия на свързване; ефемерният таен ключ се зануллява след успех или [close]. */
public class LinkingSession internal constructor(
    private val suite: CryptoSuite,
    private val ephemeral: KeyPairBytes,
    public val request: LinkingRequest,
) : AutoCloseable {
    private var finished = false

    /**
     * Дешифрира и валидира получената идентичност. При грешка сесията остава отворена (може да дойде верен
     * плик); при успех е завършена и повторно извикване дава [IllegalStateException].
     */
    public fun accept(envelope: ProvisioningEnvelope): ProvisionedIdentity {
        check(!finished) { "linking session already finished" }
        if (envelope.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(envelope.version)
        if (envelope.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()

        val shared = try {
            suite.keyAgreement.agree(ephemeral.privateKey, envelope.senderEphemeralKey)
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.ProvisioningFailed(e)
        }
        val material = try {
            provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey)
        } finally {
            shared.wipe()
        }
        val aad = provisioningAad(envelope.version, envelope.suiteId, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey)
        val plaintext = try {
            suite.aead.decrypt(material.aeadKey, material.nonce, envelope.ciphertext, aad)
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.ProvisioningFailed(e)
        } finally {
            material.close()
        }
        val decoded = try {
            decodePayload(plaintext)
        } finally {
            plaintext.fill(0)
        }
        try {
            decoded.second.verifyConsistency(suite)
        } catch (e: Throwable) {
            decoded.second.close()
            throw e
        }
        finished = true
        ephemeral.close()
        return ProvisionedIdentity(decoded.first, decoded.second)
    }

    override fun close() {
        finished = true
        ephemeral.close()
    }
}

/** Страна на ОСНОВНОТО устройство. */
public class DeviceLinkAuthorizer(
    private val suite: CryptoSuite,
    private val maxRequestAgeMillis: Long = 5L * 60 * 1000,
    private val maxClockSkewMillis: Long = 60L * 1000,
) {
    init {
        require(maxRequestAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }

    /**
     * Шифрова [identity] за устройството, изпратило [request], и му определя адрес
     * (`primary.userId`, [assignedDeviceId]). Идентификаторът на устройството обикновено идва от сървъра.
     */
    public fun authorize(
        request: LinkingRequest,
        identity: IdentityKeyPair,
        primary: PeerAddress,
        assignedDeviceId: Int,
        nowMillis: Long,
    ): ProvisioningEnvelope {
        require(assignedDeviceId >= 0 && assignedDeviceId != primary.deviceId) { "invalid assignedDeviceId" }
        if (request.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(request.version)
        if (request.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()
        val age = nowMillis - request.createdAtMillis
        if (age < -maxClockSkewMillis || age > maxRequestAgeMillis) throw ProtocolError.ProvisioningFailed()

        val senderEphemeral = suite.keyAgreement.generateKeyPair()
        try {
            val shared = try {
                suite.keyAgreement.agree(senderEphemeral.privateKey, request.ephemeralKey)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.ProvisioningFailed(e)
            }
            val material = try {
                provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, senderEphemeral.publicKey)
            } finally {
                shared.wipe()
            }
            val plaintext = encodePayload(PeerAddress(primary.userId, assignedDeviceId), identity)
            try {
                val aad = provisioningAad(
                    ProtocolVersion.V1, suite.suiteId, request.linkId, request.ephemeralKey, senderEphemeral.publicKey,
                )
                val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad)
                return ProvisioningEnvelope(ProtocolVersion.V1, suite.suiteId, senderEphemeral.publicKey, ciphertext)
            } finally {
                plaintext.fill(0)
                material.close()
            }
        } finally {
            senderEphemeral.close()
        }
    }
}

private const val PAYLOAD_VERSION = 1
private val PROVISION_MAGIC: ByteArray = "starken-e2ee/provision".encodeToByteArray()

private fun provisioningKeys(
    suite: CryptoSuite,
    shared: SecretBytes,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): MessageKeyMaterial {
    val info = Bytes.concat(linkId, newDeviceKey.copyBytes(), senderKey.copyBytes())
    val out = suite.kdf.derive(
        shared,
        DomainContext(ProtocolVersion.V1, DomainPurposes.PROVISIONING, info),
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

private fun provisioningAad(
    version: Int,
    suiteId: Int,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): ByteArray {
    val w = BinaryWriter(128)
    w.bytes(PROVISION_MAGIC)
    w.u8(version)
    w.u8(suiteId)
    w.lengthPrefixed(linkId)
    w.bytes(newDeviceKey.copyBytes())
    w.bytes(senderKey.copyBytes())
    return w.toByteArray()
}

/** payload = version u8 | address | signingPriv[32] | signingPub[32] | dhPriv[32] | dhPub[32] */
internal fun encodePayload(address: PeerAddress, identity: IdentityKeyPair): ByteArray {
    val w = BinaryWriter(256)
    try {
        w.u8(PAYLOAD_VERSION)
        w.peerAddress(address)
        identity.signing.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.signing.publicKey.copyBytes())
        identity.dh.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.dh.publicKey.copyBytes())
        return w.toByteArray()
    } finally {
        w.wipe()
    }
}

internal fun decodePayload(bytes: ByteArray): Pair<PeerAddress, IdentityKeyPair> {
    var signingPrivate: ByteArray? = null
    var dhPrivate: ByteArray? = null
    try {
        val r = BinaryReader(bytes)
        if (r.u8() != PAYLOAD_VERSION) throw ProtocolError.MalformedPacket()
        val address = r.peerAddress()
        val sp = r.bytes(PublicKeyBytes.SIZE).also { signingPrivate = it }
        val spub = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        val dp = r.bytes(PublicKeyBytes.SIZE).also { dhPrivate = it }
        val dpub = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        r.requireFullyConsumed()
        val identity = IdentityKeyPair(
            KeyPairBytes(SecretBytes.adopt(sp), spub),
            KeyPairBytes(SecretBytes.adopt(dp), dpub),
        )
        signingPrivate = null // собствеността е прехвърлена на identity
        dhPrivate = null
        return Pair(address, identity)
    } finally {
        signingPrivate?.fill(0)
        dhPrivate?.fill(0)
    }
}

/**
 * Провайдър-агностична проверка, че публичните и частните ключове си съответстват (без да се извежда публичен ключ):
 * X25519 — DH с еднократен ключ се съгласува в двете посоки; Ed25519 — подпис над случаен challenge се верифицира.
 */
internal fun IdentityKeyPair.verifyConsistency(suite: CryptoSuite) {
    val probe = suite.keyAgreement.generateKeyPair()
    try {
        val a = suite.keyAgreement.agree(dh.privateKey, probe.publicKey)
        val b = suite.keyAgreement.agree(probe.privateKey, dh.publicKey)
        val dhOk = try {
            ConstantTime.contentEquals(a.copyBytes(), b.copyBytes())
        } finally {
            a.wipe()
            b.wipe()
        }
        if (!dhOk) throw ProtocolError.ProvisioningFailed()

        val domain = DomainContext(ProtocolVersion.V1, DomainPurposes.IDENTITY_CHECK, byteArrayOf(suite.suiteId.toByte()))
        val challenge = suite.random.nextBytes(32)
        val signature = suite.signer.sign(signing.privateKey, challenge, domain)
        if (!suite.verifier.verify(signing.publicKey, challenge, signature, domain)) throw ProtocolError.ProvisioningFailed()
    } catch (e: CryptoException) {
        throw ProtocolError.ProvisioningFailed(e)
    } finally {
        probe.close()
    }
}
