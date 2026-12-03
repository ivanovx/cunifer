package dev.starken.e2ee.protocol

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
    /** Подписани ML-KEM-768 публични ключове; частните им копия вече са съхранени локално. */
    public val newOneTimeMlKemPreKeys: List<OneTimeMlKemPreKeyUpload> = emptyList(),
) {
    private val bundleBytes: ByteArray? = signedPreKeyBundle?.copyOf()

    public val signedPreKeyBundle: ByteArray? get() = bundleBytes?.copyOf()

    public val isEmpty: Boolean
        get() = bundleBytes == null && newOneTimePreKeys.isEmpty() &&
            deletedSignedPreKeyIds.isEmpty() && newOneTimeMlKemPreKeys.isEmpty()
}
