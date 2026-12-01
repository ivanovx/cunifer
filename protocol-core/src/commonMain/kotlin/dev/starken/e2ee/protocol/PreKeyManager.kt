package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite

/**
 * Политика за поддръжка на prekeys.
 *
 * - [signedPreKeyRotationMillis]: на колко време се прави нов signed prekey (по подразбиране 7 дни).
 * - [signedPreKeyRetentionMillis]: докога остарелият signed prekey се пази, за да се дешифрират закъснели първи
 *   съобщения (по подразбиране 30 дни). Трябва да е >= [BundlePolicy.maxSignedPreKeyAgeMillis], иначе инициатор, който
 *   още счита ключа за валиден, би получил [ProtocolError.KeyExpiredOrRotated].
 * - one-time prekeys: когато сървърът е останал с по-малко от [oneTimePreKeyLowWatermark], се качват нови до
 *   [oneTimePreKeyTarget].
 */
public class PreKeyPolicy(
    public val signedPreKeyRotationMillis: Long = 7L * 24 * 60 * 60 * 1000,
    public val signedPreKeyRetentionMillis: Long = 30L * 24 * 60 * 60 * 1000,
    public val oneTimePreKeyLowWatermark: Int = 20,
    public val oneTimePreKeyTarget: Int = 100,
) {
    init {
        require(signedPreKeyRotationMillis >= 1) { "rotation interval must be positive" }
        require(signedPreKeyRetentionMillis >= signedPreKeyRotationMillis) { "retention must not be shorter than rotation" }
        require(oneTimePreKeyLowWatermark >= 0) { "low watermark must be non-negative" }
        require(oneTimePreKeyTarget > oneTimePreKeyLowWatermark) { "target must exceed the low watermark" }
        require(oneTimePreKeyTarget <= PreKeyFactory.MAX_BATCH) { "target must be at most ${PreKeyFactory.MAX_BATCH}" }
    }
}

public class OneTimePreKeyUpload(public val id: Int, publicKey: ByteArray) {
    private val keyBytes: ByteArray = publicKey.copyOf()

    public val publicKey: ByteArray get() = keyBytes.copyOf()
}

/**
 * Какво да се качи на сървъра след [PreKeyManager.maintain]. Всичко вече е записано ЛОКАЛНО. Ако качването се провали:
 * one-time prekeys се попълват отново при следващото извикване (подай актуалния брой на сървъра), а текущият bundle
 * може да се вземе пак с [PreKeyManager.currentSignedPreKeyBundle] (нов signed prekey не се създава до края на интервала).
 */
public class PreKeyMaintenance(
    /** Кодиран [PreKeyBundle] БЕЗ one-time prekey с новия signed prekey; `null` ако signed prekey не е сменян. */
    signedPreKeyBundle: ByteArray?,
    public val newOneTimePreKeys: List<OneTimePreKeyUpload>,
    public val deletedSignedPreKeyIds: List<Int>,
) {
    private val bundleBytes: ByteArray? = signedPreKeyBundle?.copyOf()

    public val signedPreKeyBundle: ByteArray? get() = bundleBytes?.copyOf()

    public val isEmpty: Boolean
        get() = bundleBytes == null && newOneTimePreKeys.isEmpty() && deletedSignedPreKeyIds.isEmpty()
}

/**
 * Поддържа prekeys на устройството: ротира signed prekey, изтрива остарелите след срока на задържане и попълва
 * one-time prekeys според броя, който реално има сървърът. ID-тата идват от монотонен брояч в [PreKeyStore]
 * ([PreKeyStore.allocateIds]) и никога не се повтарят. Вика се при старт и периодично (напр. на няколко часа);
 * не бива да се изпълнява паралелно със себе си.
 */
public class PreKeyManager(
    private val suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val preKeys: PreKeyStore,
    private val policy: PreKeyPolicy = PreKeyPolicy(),
    private val nowMillis: () -> Long,
) {
    /** Bundle (без one-time prekey) с ТЕКУЩИЯ signed prekey — за първа регистрация или повторно качване; `null` ако още няма. */
    public suspend fun currentSignedPreKeyBundle(): ByteArray? {
        val newest = preKeys.listSignedPreKeys().maxByOrNull { it.timestampMillis } ?: return null
        val record = preKeys.loadSignedPreKey(newest.id) ?: return null
        try {
            return PreKeyFactory(suite).buildBundle(
                identities.getLocalAddress(), identities.getRegistrationId(), identities.getLocalIdentity(), record, null,
            ).encode()
        } finally {
            record.close()
        }
    }

    /** @param serverOneTimePreKeyCount колко one-time prekeys сървърът още държи за това устройство (авторитетният брой). */
    public suspend fun maintain(serverOneTimePreKeyCount: Int): PreKeyMaintenance {
        require(serverOneTimePreKeyCount >= 0) { "server count must be non-negative" }
        val now = nowMillis()
        val factory = PreKeyFactory(suite)
        val address = identities.getLocalAddress()
        val identity = identities.getLocalIdentity()
        val registrationId = identities.getRegistrationId()

        // 1) signed prekey: нов при липса или изтекъл интервал
        val existing = preKeys.listSignedPreKeys()
        val newest = existing.maxByOrNull { it.timestampMillis }
        var bundleBytes: ByteArray? = null
        val currentId: Int
        if (newest == null || now - newest.timestampMillis >= policy.signedPreKeyRotationMillis) {
            val id = preKeys.allocateIds(PreKeyKind.SIGNED, 1)
            val record = factory.generateSignedPreKey(identity, address, registrationId, id, now)
            try {
                preKeys.storeSignedPreKey(record)
                bundleBytes = factory.buildBundle(address, registrationId, identity, record, null).encode()
            } finally {
                record.close()
            }
            currentId = id
        } else {
            currentId = newest.id
        }

        // 2) остарели signed prekeys (никога текущият)
        val deleted = ArrayList<Int>()
        for (info in existing) {
            if (info.id != currentId && now - info.timestampMillis > policy.signedPreKeyRetentionMillis) {
                if (preKeys.deleteSignedPreKey(info.id)) deleted += info.id
            }
        }

        // 3) one-time prekeys според броя на сървъра
        val uploads = ArrayList<OneTimePreKeyUpload>()
        if (serverOneTimePreKeyCount < policy.oneTimePreKeyLowWatermark) {
            val count = policy.oneTimePreKeyTarget - serverOneTimePreKeyCount
            val first = preKeys.allocateIds(PreKeyKind.ONE_TIME, count)
            val records = factory.generateOneTimePreKeys(first, count)
            try {
                preKeys.storeOneTimePreKeys(records)
                records.forEach { uploads += OneTimePreKeyUpload(it.id, it.keyPair.publicKey.copyBytes()) }
            } finally {
                records.forEach { it.close() }
            }
        }
        return PreKeyMaintenance(bundleBytes, uploads, deleted)
    }
}
