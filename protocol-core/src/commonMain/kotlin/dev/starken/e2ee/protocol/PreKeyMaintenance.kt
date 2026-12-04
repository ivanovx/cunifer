package dev.starken.e2ee.protocol

/**
 * Какво да се качи на сървъра след [PreKeyManager.maintain]. One-time upload-и остават в устойчивата опашка до
 * потвърждение чрез [PreKeyManager.acknowledgePublishedOneTimePreKeys]; след срив същите ID-та и байтове се връщат
 * повторно. Частните ключове не се изтриват при потвърждение, защото сървърът може вече да ги е предоставил.
 * Текущият signed bundle може да се вземе повторно с [PreKeyManager.currentSignedPreKeyBundle].
 */
public class PreKeyMaintenance(
    /** Кодиран [PreKeyBundle] БЕЗ one-time prekey с новия signed prekey; `null` ако signed prekey не е сменян. */
    signedPreKeyBundle: ByteArray?,
    /** Pending upload records, including retries from earlier maintain calls. */
    public val newOneTimePreKeys: List<OneTimePreKeyUpload>,
    public val deletedSignedPreKeyIds: List<Int>,
    /** Подписани ML-KEM-768 публични ключове; частните им копия вече са съхранени локално. */
    /** Pending signed upload records, including retries from earlier maintain calls. */
    public val newOneTimeMlKemPreKeys: List<OneTimeMlKemPreKeyUpload> = emptyList(),
) {
    private val bundleBytes: ByteArray? = signedPreKeyBundle?.copyOf()

    public val signedPreKeyBundle: ByteArray? get() = bundleBytes?.copyOf()

    public val isEmpty: Boolean
        get() = bundleBytes == null && newOneTimePreKeys.isEmpty() &&
            deletedSignedPreKeyIds.isEmpty() && newOneTimeMlKemPreKeys.isEmpty()
}
