package dev.starken.e2ee.crypto

public object ProtocolVersion {
    public const val V1: Int = 1
}

/** Централизирани етикети за domain separation. Всеки KDF/подпис ползва точно един от тях. */
public object DomainPurposes {
    public const val X3DH_SECRET: String = "x3dh/shared-secret"
    public const val RATCHET_ROOT: String = "ratchet/root"
    public const val RATCHET_CHAIN: String = "ratchet/chain"
    public const val MESSAGE_KEY: String = "ratchet/message-key"
    public const val SIGNED_PREKEY: String = "sig/signed-prekey"
    public const val PREKEY_BUNDLE: String = "sig/prekey-bundle"
    public const val SENDER_KEY_CHAIN: String = "group/sender-key-chain"
    public const val ATTACHMENT_KEY: String = "media/attachment"
    public const val MEDIA_FRAME_KEY: String = "media/frame"
    public const val PREKEY_MESSAGE: String = "x3dh/prekey-message"
    public const val STORAGE: String = "storage/at-rest"
    public const val PROVISIONING: String = "provision/envelope"
    public const val IDENTITY_CHECK: String = "identity/consistency-check"
}

/**
 * Неизменяем дескриптор на домейна: (версия, предназначение, контекст, сол).
 *
 * Каноничното кодиране е с изрични дължини (big-endian), така че различни тройки никога не
 * дават един и същи байт низ (напр. purpose="ab"+ctx="c" ≠ purpose="a"+ctx="bc").
 */
public class DomainContext(
    public val protocolVersion: Int,
    public val purpose: String,
    contextInfo: ByteArray = ByteArray(0),
    salt: ByteArray? = null,
) {
    private val purposeBytes: ByteArray = purpose.encodeToByteArray()
    private val contextInfoBytes: ByteArray = contextInfo.copyOf()
    private val saltBytes: ByteArray? = salt?.copyOf()

    init {
        require(protocolVersion in 0..255) { "protocolVersion must fit in one byte" }
        require(purposeBytes.isNotEmpty() && purposeBytes.size <= 255) { "purpose must be 1..255 bytes" }
    }

    public val contextInfo: ByteArray get() = contextInfoBytes.copyOf()
    public val salt: ByteArray? get() = saltBytes?.copyOf()

    internal fun saltOrNull(): ByteArray? = saltBytes

    /** Каноничен `info` вход за HKDF. */
    public fun encodeInfo(): ByteArray =
        Bytes.concat(
            INFO_MAGIC,
            byteArrayOf(protocolVersion.toByte()),
            Bytes.u16be(purposeBytes.size),
            purposeBytes,
            Bytes.u32be(contextInfoBytes.size),
            contextInfoBytes,
        )

    /** Домейн-свързан вход за подпис: подписът не може да бъде пренесен в друг контекст. */
    public fun signingPayload(message: ByteArray): ByteArray =
        Bytes.concat(SIG_MAGIC, encodeInfo(), Bytes.u32be(message.size), message)

    /** Занулява вътрешното копие на солта (ако е чувствителна, напр. root key). */
    public fun wipe() {
        saltBytes?.fill(0)
    }

    private companion object {
        val INFO_MAGIC: ByteArray = "starken-e2ee/info".encodeToByteArray()
        val SIG_MAGIC: ByteArray = "starken-e2ee/sig".encodeToByteArray()
    }
}
