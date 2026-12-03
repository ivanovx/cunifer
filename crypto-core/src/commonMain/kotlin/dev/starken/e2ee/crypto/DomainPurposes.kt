package dev.starken.e2ee.crypto

/** Централизирани етикети за domain separation. Всеки KDF/подпис ползва точно един от тях. */
public object DomainPurposes {
    public const val X3DH_SECRET: String = "x3dh/shared-secret"
    public const val PQXDH_SECRET: String = "pqxdh/shared-secret"
    public const val RATCHET_ROOT: String = "ratchet/root"
    public const val RATCHET_CHAIN: String = "ratchet/chain"
    public const val MESSAGE_KEY: String = "ratchet/message-key"
    public const val SIGNED_PREKEY: String = "sig/signed-prekey"
    public const val SIGNED_ML_KEM_PREKEY: String = "sig/signed-ml-kem-prekey"
    public const val PREKEY_BUNDLE: String = "sig/prekey-bundle"
    public const val SENDER_KEY_CHAIN: String = "group/sender-key-chain"
    public const val ATTACHMENT_KEY: String = "media/attachment"
    public const val MEDIA_FRAME_KEY: String = "media/frame"
    public const val PREKEY_MESSAGE: String = "x3dh/prekey-message"
    public const val STORAGE: String = "storage/at-rest"
    public const val PROVISIONING: String = "provision/envelope"
    public const val IDENTITY_CHECK: String = "identity/consistency-check"
}
