package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.OneTimePreKeyRecord
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyRecord
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyUpload
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.OneTimePreKeyUpload
import dev.starken.e2ee.protocol.PreKeyFactory
import dev.starken.e2ee.protocol.PreKeyKind
import dev.starken.e2ee.protocol.PreKeyStore
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.SignedPreKeyInfo
import dev.starken.e2ee.protocol.SignedPreKeyRecord

public class PersistentPreKeyStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
) : PreKeyStore {
    internal fun belongsTo(store: BlobStore): Boolean = blobs === store

    internal fun consumeOneTimePreKeys(
        tx: BlobTransaction,
        classicalKeyId: Int?,
        mlKemKeyId: Int?,
    ): Boolean {
        val classicalKey = classicalKeyId?.toString()
        val mlKemKey = mlKemKeyId?.toString()
        if (classicalKey != null && tx.get(Tables.ONE_TIME_PREKEYS, classicalKey) == null) return false
        if (mlKemKey != null && tx.get(Tables.ONE_TIME_ML_KEM_PREKEYS, mlKemKey) == null) return false
        if (classicalKey != null) tx.delete(Tables.ONE_TIME_PREKEYS, classicalKey)
        if (mlKemKey != null) tx.delete(Tables.ONE_TIME_ML_KEM_PREKEYS, mlKemKey)
        return true
    }

    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        blobs.transaction { tx ->
            val key = record.id.toString()
            tx.put(
                Tables.SIGNED_PREKEYS,
                key,
                protector.sealTo(Tables.SIGNED_PREKEYS, key, StateCodec.encodeSignedPreKey(record)),
            )
        }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? =
        blobs.transaction { tx ->
            val key = keyId.toString()
            tx.get(Tables.SIGNED_PREKEYS, key)?.let { sealed ->
                decrypt(Tables.SIGNED_PREKEYS, key, sealed, StateCodec::decodeSignedPreKey)
            }
        }

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        blobs.transaction { tx ->
            for (record in records) {
                val key = record.id.toString()
                tx.put(
                    Tables.ONE_TIME_PREKEYS,
                    key,
                    protector.sealTo(Tables.ONE_TIME_PREKEYS, key, StateCodec.encodeOneTimePreKey(record)),
                )
            }
        }
    }

    override suspend fun storeOneTimePreKeysForUpload(records: List<OneTimePreKeyRecord>) {
        require(records.size == records.map { it.id }.toSet().size && records.all { it.id >= 0 }) {
            "prekey upload IDs must be unique and non-negative"
        }
        blobs.transaction { tx ->
            for (record in records) {
                val key = record.id.toString()
                tx.put(
                    Tables.ONE_TIME_PREKEYS,
                    key,
                    protector.sealTo(Tables.ONE_TIME_PREKEYS, key, StateCodec.encodeOneTimePreKey(record)),
                )
                val upload = BinaryWriter(1 + dev.starken.e2ee.crypto.PublicKeyBytes.SIZE)
                try {
                    upload.u8(1)
                    upload.bytes(record.keyPair.publicKey.copyBytes())
                    tx.put(
                        Tables.PENDING_ONE_TIME_PREKEY_UPLOADS,
                        key,
                        protector.sealTo(Tables.PENDING_ONE_TIME_PREKEY_UPLOADS, key, upload.toByteArray()),
                    )
                } finally {
                    upload.wipe()
                }
            }
        }
    }

    override suspend fun listPendingOneTimePreKeyUploads(): List<OneTimePreKeyUpload> =
        blobs.transaction { tx ->
            tx.scan(Tables.PENDING_ONE_TIME_PREKEY_UPLOADS, "").map { entry ->
                val keyId = entry.key.toIntOrNull()?.takeIf { it >= 0 }
                    ?: throw ProtocolError.StorageError(IllegalStateException("invalid pending prekey ID"))
                val plaintext = protector.openFrom(Tables.PENDING_ONE_TIME_PREKEY_UPLOADS, entry.key, entry.value)
                try {
                    decoding {
                        val reader = BinaryReader(plaintext)
                        if (reader.u8() != 1) throw ProtocolError.MalformedPacket()
                        val upload = OneTimePreKeyUpload(
                            keyId,
                            reader.bytes(dev.starken.e2ee.crypto.PublicKeyBytes.SIZE),
                        )
                        reader.requireFullyConsumed()
                        upload
                    }
                } finally {
                    plaintext.fill(0)
                }
            }.sortedBy { it.id }
        }

    override suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord? =
        blobs.transaction { tx ->
            val key = keyId.toString()
            tx.get(Tables.ONE_TIME_PREKEYS, key)?.let { sealed ->
                decrypt(Tables.ONE_TIME_PREKEYS, key, sealed, StateCodec::decodeOneTimePreKey)
            }
        }

    override suspend fun consumeOneTimePreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            val key = keyId.toString()
            val existed = tx.get(Tables.ONE_TIME_PREKEYS, key) != null
            tx.delete(Tables.ONE_TIME_PREKEYS, key)
            existed
        }

    override suspend fun oneTimePreKeyCount(): Int =
        blobs.transaction { tx -> tx.scan(Tables.ONE_TIME_PREKEYS, "").size }

    override suspend fun storeOneTimeMlKemPreKeys(records: List<OneTimeMlKemPreKeyRecord>) {
        blobs.transaction { tx ->
            for (record in records) {
                val key = record.id.toString()
                tx.put(
                    Tables.ONE_TIME_ML_KEM_PREKEYS,
                    key,
                    protector.sealTo(
                        Tables.ONE_TIME_ML_KEM_PREKEYS, key, StateCodec.encodeOneTimeMlKemPreKey(record),
                    ),
                )
            }
        }
    }

    override suspend fun storeOneTimeMlKemPreKeysForUpload(
        records: List<OneTimeMlKemPreKeyRecord>,
        uploads: List<OneTimeMlKemPreKeyUpload>,
    ) {
        require(records.size == records.map { it.id }.toSet().size)
        require(records.all { it.id >= 0 } && uploads.all { it.id >= 0 })
        require(uploads.size == uploads.map { it.id }.toSet().size)
        require(records.map { it.id }.toSet() == uploads.map { it.id }.toSet()) {
            "each ML-KEM key must have exactly one upload record"
        }
        val uploadsById = uploads.associateBy { it.id }
        blobs.transaction { tx ->
            for (record in records) {
                val key = record.id.toString()
                tx.put(
                    Tables.ONE_TIME_ML_KEM_PREKEYS,
                    key,
                    protector.sealTo(
                        Tables.ONE_TIME_ML_KEM_PREKEYS, key, StateCodec.encodeOneTimeMlKemPreKey(record),
                    ),
                )
                val upload = checkNotNull(uploadsById[record.id])
                val writer = BinaryWriter(
                    1 + dev.starken.e2ee.crypto.MlKem768PublicKey.PUBLIC_KEY_SIZE +
                        dev.starken.e2ee.protocol.PreKeyBundle.SIGNATURE_SIZE,
                )
                try {
                    writer.u8(1)
                    writer.bytes(upload.publicKey.copyBytes())
                    writer.bytes(upload.signature)
                    tx.put(
                        Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS,
                        key,
                        protector.sealTo(Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS, key, writer.toByteArray()),
                    )
                } finally {
                    writer.wipe()
                }
            }
        }
    }

    override suspend fun listPendingOneTimeMlKemPreKeyUploads(): List<OneTimeMlKemPreKeyUpload> =
        blobs.transaction { tx ->
            tx.scan(Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS, "").map { entry ->
                val keyId = entry.key.toIntOrNull()?.takeIf { it >= 0 }
                    ?: throw ProtocolError.StorageError(IllegalStateException("invalid pending ML-KEM prekey ID"))
                val plaintext = protector.openFrom(Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS, entry.key, entry.value)
                try {
                    decoding {
                        val reader = BinaryReader(plaintext)
                        if (reader.u8() != 1) throw ProtocolError.MalformedPacket()
                        val publicKey = dev.starken.e2ee.crypto.MlKem768PublicKey(
                            reader.bytes(dev.starken.e2ee.crypto.MlKem768PublicKey.PUBLIC_KEY_SIZE),
                        )
                        val signature = reader.bytes(dev.starken.e2ee.protocol.PreKeyBundle.SIGNATURE_SIZE)
                        reader.requireFullyConsumed()
                        OneTimeMlKemPreKeyUpload(keyId, publicKey, signature)
                    }
                } finally {
                    plaintext.fill(0)
                }
            }.sortedBy { it.id }
        }

    override suspend fun acknowledgeOneTimePreKeyUploads(classicalIds: Set<Int>, mlKemIds: Set<Int>) {
        require(classicalIds.all { it >= 0 } && mlKemIds.all { it >= 0 }) { "prekey IDs must be non-negative" }
        blobs.transaction { tx ->
            classicalIds.forEach { tx.delete(Tables.PENDING_ONE_TIME_PREKEY_UPLOADS, it.toString()) }
            mlKemIds.forEach { tx.delete(Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS, it.toString()) }
        }
    }

    override suspend fun loadOneTimeMlKemPreKey(keyId: Int): OneTimeMlKemPreKeyRecord? =
        blobs.transaction { tx ->
            val key = keyId.toString()
            tx.get(Tables.ONE_TIME_ML_KEM_PREKEYS, key)?.let { sealed ->
                decrypt(Tables.ONE_TIME_ML_KEM_PREKEYS, key, sealed, StateCodec::decodeOneTimeMlKemPreKey)
            }
        }

    override suspend fun consumeOneTimeMlKemPreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            val key = keyId.toString()
            val existed = tx.get(Tables.ONE_TIME_ML_KEM_PREKEYS, key) != null
            tx.delete(Tables.ONE_TIME_ML_KEM_PREKEYS, key)
            existed
        }

    override suspend fun oneTimeMlKemPreKeyCount(): Int =
        blobs.transaction { tx -> tx.scan(Tables.ONE_TIME_ML_KEM_PREKEYS, "").size }

    override suspend fun consumeOneTimePreKeys(classicalKeyId: Int?, mlKemKeyId: Int?): Boolean =
        blobs.transaction { tx -> consumeOneTimePreKeys(tx, classicalKeyId, mlKemKeyId) }

    override suspend fun allocateIds(kind: PreKeyKind, count: Int): Int {
        require(count in 1..PreKeyFactory.MAX_BATCH) { "invalid count" }
        return blobs.transaction { tx ->
            val key = when (kind) {
                PreKeyKind.SIGNED -> "prekey-id-signed"
                PreKeyKind.ONE_TIME -> "prekey-id-onetime"
                PreKeyKind.ONE_TIME_ML_KEM -> "prekey-id-onetime-mlkem"
            }
            val first = tx.get(Tables.META, key)?.let { decoding { BinaryReader(it).u32() } } ?: 1L
            if (first + count - 1 > Int.MAX_VALUE) {
                throw ProtocolError.StorageError(IllegalStateException("prekey id space exhausted"))
            }
            val w = BinaryWriter(4)
            w.u32(first + count)
            tx.put(Tables.META, key, w.toByteArray())
            first.toInt()
        }
    }

    override suspend fun listSignedPreKeys(): List<SignedPreKeyInfo> =
        blobs.transaction { tx ->
            tx.scan(Tables.SIGNED_PREKEYS, "").map { entry ->
                val record = decrypt(Tables.SIGNED_PREKEYS, entry.key, entry.value, StateCodec::decodeSignedPreKey)
                try {
                    SignedPreKeyInfo(record.id, record.timestampMillis)
                } finally {
                    record.close()
                }
            }.sortedBy { it.id }
        }

    override suspend fun deleteSignedPreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            val key = keyId.toString()
            val existed = tx.get(Tables.SIGNED_PREKEYS, key) != null
            tx.delete(Tables.SIGNED_PREKEYS, key)
            existed
        }

    private fun <T> decrypt(table: String, key: String, sealed: ByteArray, decode: (ByteArray) -> T): T {
        val plaintext = protector.openFrom(table, key, sealed)
        try {
            return decode(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }
}
