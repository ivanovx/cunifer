package dev.starken.e2ee.protocol

/**
 * Хранилище за prekeys. Едноктратните ключове се консумират САМО след успешен handshake
 * (spec §6.2: при грешка не се консумира нищо).
 */
public interface PreKeyStore {
    /** Сторът пази СОБСТВЕНО копие; извикващият запазва собствеността върху [record]. */
    public suspend fun storeSignedPreKey(record: SignedPreKeyRecord)

    /** Връща НЕЗАВИСИМО копие — извикващият го затваря ([AutoCloseable]) след употреба. */
    public suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord?

    public suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>)

    /** Връща НЕЗАВИСИМО копие — извикващият го затваря след употреба. */
    public suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?

    /** Атомарно: `true` точно веднъж за даден id; ключът се зануллява. */
    public suspend fun consumeOneTimePreKey(keyId: Int): Boolean

    public suspend fun oneTimePreKeyCount(): Int

    /**
     * Резервира [count] поредни ID-та, които НИКОГА не се използват повторно (монотонен брояч, постоянен при рестарт).
     * Връща първото. Повторно ID би накарало инициатор, който е взел стария ключ, да се провали при handshake.
     */
    public suspend fun allocateIds(kind: PreKeyKind, count: Int): Int

    /** Само метаданни — без тайни. */
    public suspend fun listSignedPreKeys(): List<SignedPreKeyInfo>

    public suspend fun deleteSignedPreKey(keyId: Int): Boolean
}
