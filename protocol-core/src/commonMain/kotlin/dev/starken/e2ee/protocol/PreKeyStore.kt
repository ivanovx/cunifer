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

    /**
     * Atomically stores private keys and their public upload records. Stores that cannot provide this
     * guarantee must fail explicitly rather than leave an unrecoverable private-key-only record.
     */
    public suspend fun storeOneTimePreKeysForUpload(records: List<OneTimePreKeyRecord>) {
        throw ProtocolError.StorageError(IllegalStateException("durable prekey upload queue is not supported"))
    }

    public suspend fun listPendingOneTimePreKeyUploads(): List<OneTimePreKeyUpload> =
        throw ProtocolError.StorageError(IllegalStateException("durable prekey upload queue is not supported"))

    public suspend fun listPendingOneTimeMlKemPreKeyUploads(): List<OneTimeMlKemPreKeyUpload> =
        throw ProtocolError.StorageError(IllegalStateException("durable prekey upload queue is not supported"))

    /** Acknowledge only IDs whose upload the server has confirmed; private keys remain stored for handshakes. */
    public suspend fun acknowledgeOneTimePreKeyUploads(classicalIds: Set<Int>, mlKemIds: Set<Int>) {
        throw ProtocolError.StorageError(IllegalStateException("durable prekey upload queue is not supported"))
    }

    /** Atomically stores private keys and signed public upload records. */
    public suspend fun storeOneTimeMlKemPreKeysForUpload(
        records: List<OneTimeMlKemPreKeyRecord>,
        uploads: List<OneTimeMlKemPreKeyUpload>,
    ) {
        throw ProtocolError.StorageError(IllegalStateException("durable prekey upload queue is not supported"))
    }

    /** Връща НЕЗАВИСИМО копие — извикващият го затваря след употреба. */
    public suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord?

    /** Атомарно: `true` точно веднъж за даден id; ключът се зануллява. */
    public suspend fun consumeOneTimePreKey(keyId: Int): Boolean

    public suspend fun oneTimePreKeyCount(): Int

    public suspend fun storeOneTimeMlKemPreKeys(records: List<OneTimeMlKemPreKeyRecord>) {
        throw ProtocolError.PostQuantumUnavailable()
    }

    /** Връща независимо копие; извикващият го затваря след употреба. */
    public suspend fun loadOneTimeMlKemPreKey(keyId: Int): OneTimeMlKemPreKeyRecord? {
        throw ProtocolError.PostQuantumUnavailable()
    }

    /** Атомарно консумира и занулява еднократния ML-KEM private key. */
    public suspend fun consumeOneTimeMlKemPreKey(keyId: Int): Boolean {
        throw ProtocolError.PostQuantumUnavailable()
    }

    public suspend fun oneTimeMlKemPreKeyCount(): Int {
        throw ProtocolError.PostQuantumUnavailable()
    }

    /** Consumes handshake keys atomically. Stores supporting V2 must override this for ML-KEM keys. */
    public suspend fun consumeOneTimePreKeys(classicalKeyId: Int?, mlKemKeyId: Int?): Boolean {
        if (mlKemKeyId != null) throw ProtocolError.PostQuantumUnavailable()
        return classicalKeyId == null || consumeOneTimePreKey(classicalKeyId)
    }

    /**
     * Резервира [count] поредни ID-та, които НИКОГА не се използват повторно (монотонен брояч, постоянен при рестарт).
     * Връща първото. Повторно ID би накарало инициатор, който е взел стария ключ, да се провали при handshake.
     */
    public suspend fun allocateIds(kind: PreKeyKind, count: Int): Int

    /** Само метаданни — без тайни. */
    public suspend fun listSignedPreKeys(): List<SignedPreKeyInfo>

    public suspend fun deleteSignedPreKey(keyId: Int): Boolean
}
